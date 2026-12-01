import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from flask import (
    Blueprint, Flask, abort, current_app, flash, g, redirect, render_template, request, send_file, session, url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from backup import copy_database
from container_ports import binding_label, check_publication, published_ports
from recovery import backfill_containers, replace_inventory, stage_inventory

PAGE_SIZE = 64
SESSION_SECONDS = 12 * 60 * 60
RESTORE_MAX_BYTES = 64 * 1024 * 1024
VIP_ROLES = {'failover': 'Failover member', 'consumer': 'Consumer'}
SCHEMA = Path(__file__).with_name('schema.sql').read_text(encoding='utf-8')
ui = Blueprint('ui', __name__)


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.environ.get('DOCTRINOPOLIS_DB', Path(app.instance_path) / 'inventory.sqlite3'),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=os.environ.get('DOCTRINOPOLIS_HTTPS') == '1',
        MAX_CONTENT_LENGTH=32 * 1024,
    )
    if config:
        app.config.update(config)
    path = Path(app.config['DATABASE'])
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.touch(mode=0o600, exist_ok=True)
    app.teardown_appcontext(close_db)
    with app.app_context():
        db = get_db()
        db.execute('PRAGMA journal_mode = WAL')
        db.executescript(SCHEMA)
        migrate_inventory(db)
        app.secret_key = db.execute("SELECT value FROM settings WHERE key = 'secret'").fetchone()[0]

    app.before_request(check_access)
    app.after_request(response_headers)
    app.jinja_env.globals.update(csrf=csrf, ip_text=ip_text, binding_label=binding_label, page_size=PAGE_SIZE)
    app.register_blueprint(ui)
    return app


def migrate_inventory(db):
    # The address-table rebuild must retain the port rows that reference it.
    db.execute('PRAGMA foreign_keys = OFF')
    try:
        with db:
            db.execute('BEGIN IMMEDIATE')
            migrate_host_columns(db)
            backfill_containers(db)
            if 'enabled' not in {column['name'] for column in db.execute('PRAGMA table_info(users)')}:
                db.execute('ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))')
            if 'vlan_id' not in {column['name'] for column in db.execute('PRAGMA table_info(networks)')}:
                db.execute('ALTER TABLE networks ADD COLUMN vlan_id INTEGER '
                           "CHECK (vlan_id IS NULL OR (typeof(vlan_id) = 'integer' AND vlan_id BETWEEN 1 AND 4094))")
            if 'virtual_name' not in {column['name'] for column in db.execute('PRAGMA table_info(addresses)')}:
                migrate_address_owners(db)
            db.execute('INSERT OR IGNORE INTO settings VALUES (?, ?)', ('secret', secrets.token_hex(32)))
    finally:
        db.execute('PRAGMA foreign_keys = ON')


def migrate_address_owners(db):
    db.execute('''
        CREATE TABLE addresses_with_virtual_ips (
            network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE RESTRICT,
            ip INTEGER NOT NULL,
            host_id INTEGER REFERENCES hosts(id) ON DELETE RESTRICT,
            virtual_name TEXT,
            interface TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL DEFAULT '',
            gateway INTEGER NOT NULL DEFAULT 0 CHECK (gateway IN (0, 1)),
            default_gateway INTEGER NOT NULL DEFAULT 0 CHECK (default_gateway IN (0, 1)),
            CHECK (default_gateway <= gateway),
            CHECK ((host_id IS NOT NULL AND virtual_name IS NULL) OR
                   (host_id IS NULL AND virtual_name IS NOT NULL AND length(trim(virtual_name)) BETWEEN 1 AND 80)),
            PRIMARY KEY (network_id, ip)
        )
    ''')
    db.execute('''
        INSERT INTO addresses_with_virtual_ips (network_id, ip, host_id, interface, description, gateway, default_gateway)
        SELECT network_id, ip, host_id, interface, description, gateway, default_gateway FROM addresses
    ''')
    db.execute('DROP TABLE addresses')
    db.execute('ALTER TABLE addresses_with_virtual_ips RENAME TO addresses')
    db.execute('CREATE INDEX addresses_host ON addresses (host_id)')
    db.execute('CREATE UNIQUE INDEX network_default_gateway ON addresses (network_id) WHERE default_gateway = 1')
    if db.execute('PRAGMA foreign_key_check').fetchone() is not None:
        raise sqlite3.IntegrityError('Cannot upgrade address ownership while foreign-key violations exist.')


def migrate_host_columns(db):
    columns = {column['name'] for column in db.execute('PRAGMA table_info(hosts)')}
    if 'docker_host' not in columns:
        db.execute('ALTER TABLE hosts ADD COLUMN docker_host INTEGER NOT NULL DEFAULT 0 CHECK (docker_host IN (0, 1))')
    if 'docker_host_id' not in columns:
        db.execute('ALTER TABLE hosts ADD COLUMN docker_host_id INTEGER REFERENCES hosts(id) ON DELETE RESTRICT '
                   'CHECK (docker_host_id IS NULL OR vm_host_id IS NULL)')
    db.execute('CREATE INDEX IF NOT EXISTS hosts_docker_host ON hosts (docker_host_id)')


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(current_app.config['DATABASE'], timeout=10)
        g.db.row_factory = sqlite3.Row
        g.db.execute('PRAGMA foreign_keys = ON')
    return g.db


def close_db(_error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def csrf():
    if 'csrf' not in session:
        session['csrf'] = secrets.token_hex(32)
    return session['csrf']


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def signed_in_user(db):
    token = session.get('login')
    if not token:
        return None
    return db.execute(
        'SELECT users.* FROM users JOIN login_sessions ON users.id = login_sessions.user_id '
        'WHERE token_hash = ? AND expires_at > ? AND enabled = 1', (token_hash(token), int(time.time())),
    ).fetchone()


def check_access():
    if request.endpoint in (None, 'static'):
        return
    db = get_db()
    if request.method in ('GET', 'HEAD'):
        db.execute('BEGIN')  # Keep each page on one consistent snapshot during a live restore.
    g.user = signed_in_user(db)
    g.needs_setup = db.execute('SELECT 1 FROM users LIMIT 1').fetchone() is None
    if request.endpoint in ('ui.backups', 'ui.download_backup', 'ui.restore_backup'):
        if g.user is None:
            return redirect(url_for('ui.setup' if g.needs_setup else 'ui.login'))
        if g.user['role'] != 'admin':
            abort(403)
    if request.endpoint == 'ui.restore_backup':
        request.max_content_length = RESTORE_MAX_BYTES + 64 * 1024  # Allow for multipart form headers.
    if request.method == 'POST':
        expected = session.get('csrf', '')
        supplied = request.form.get('csrf', '')
        if not expected or not hmac.compare_digest(expected.encode(), supplied.encode()):
            abort(400, 'Invalid form token. Reload the page and try again.')
    if g.needs_setup and request.endpoint != 'ui.setup':
        return redirect(url_for('ui.setup'))
    if not g.user and request.endpoint not in ('ui.setup', 'ui.login'):
        return redirect(url_for('ui.login'))
    if request.endpoint in ('ui.change', 'ui.users', 'ui.audit_log') and g.user['role'] != 'admin':
        abort(403)


def response_headers(response):
    if request.endpoint != 'static':
        response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    return response


def audit(action, target, actor=None):
    get_db().execute('INSERT INTO audit (actor, action, target) VALUES (?, ?, ?)',
                     (actor or g.user['username'], action, target))


def field(name, limit=255, required=False):
    value = request.form.get(name, '').strip()
    if (required and not value) or len(value) > limit:
        raise ValueError(f'Enter a valid {name.replace("_", " ")} (up to {limit} characters).')
    return value


def new_password_hash():
    password = request.form.get('password', '')
    if not 12 <= len(password) <= 256:
        raise ValueError('Use a password of 12 to 256 characters.')
    return generate_password_hash(password)


def add_user(role):
    username = field('username', 50, required=True)
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', username):
        raise ValueError('Use letters, digits, dots, underscores or hyphens in the username.')
    if role not in ('admin', 'viewer'):
        raise ValueError('Select a valid role.')
    db = get_db()
    if db.execute('SELECT 1 FROM users WHERE username = ?', (username,)).fetchone():
        raise ValueError('That username already exists.')
    db.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
               (username, new_password_hash(), role))
    return username


@ui.route('/setup', methods=['GET', 'POST'])
def setup():
    if not g.needs_setup:
        return redirect(url_for('ui.login'))
    if request.method == 'POST':
        try:
            with get_db() as db:
                db.execute('BEGIN IMMEDIATE')
                if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                    return redirect(url_for('ui.login'))
                username = add_user('admin')
                audit('Created administrator', username, actor=username)
            flash('Administrator created. Sign in to continue.')
            return redirect(url_for('ui.login'))
        except ValueError as error:
            flash(str(error), 'error')
    return render_template('auth.html', setup=True)


@ui.route('/login', methods=['GET', 'POST'])
def login():
    if g.user:
        return redirect(url_for('ui.home'))
    if request.method == 'POST':
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?',
                          (request.form.get('username', '').strip(),)).fetchone()
        password = request.form.get('password', '')
        if user and user['enabled'] and len(password) <= 256 and check_password_hash(user['password_hash'], password):
            token = secrets.token_urlsafe(32)
            now = int(time.time())
            with db:
                db.execute('BEGIN IMMEDIATE')
                unchanged = db.execute('SELECT 1 FROM users WHERE id = ? AND enabled = 1 AND password_hash = ?',
                                       (user['id'], user['password_hash'])).fetchone()
                if unchanged:
                    db.execute('DELETE FROM login_sessions WHERE expires_at <= ?', (now,))
                    db.execute('INSERT INTO login_sessions VALUES (?, ?, ?)',
                               (token_hash(token), user['id'], now + SESSION_SECONDS))
            if unchanged:
                session.clear()
                session['login'] = token
                return redirect(url_for('ui.home'))
        flash('Invalid username or password.', 'error')
    return render_template('auth.html', setup=False)


def replace_password(db, user_id, password_hash):
    db.execute('UPDATE users SET password_hash = ? WHERE id = ?', (password_hash, user_id))
    db.execute('DELETE FROM login_sessions WHERE user_id = ?', (user_id,))


@ui.route('/account', methods=['GET', 'POST'])
def account():
    if request.method == 'POST':
        try:
            with get_db() as db:
                db.execute('BEGIN IMMEDIATE')
                user = signed_in_user(db)
                if not user:
                    return redirect(url_for('ui.login'))
                current = request.form.get('current_password', '')
                if len(current) > 256 or not check_password_hash(user['password_hash'], current):
                    raise ValueError('Current password is incorrect.')
                if request.form.get('password', '') != request.form.get('confirm_password', ''):
                    raise ValueError('The new passwords do not match.')
                replace_password(db, user['id'], new_password_hash())
                audit('Changed password', user['username'])
            session.clear()
            flash('Password changed. Sign in with your new password.')
            return redirect(url_for('ui.login'), 303)
        except ValueError as error:
            flash(str(error), 'error')
    return render_template('account.html', view='account')


@ui.post('/logout')
def logout():
    with get_db() as db:
        db.execute('DELETE FROM login_sessions WHERE token_hash = ?', (token_hash(session['login']),))
    session.clear()
    return redirect(url_for('ui.login'))


def ip_text(ip):
    return str(ipaddress.IPv4Address(ip))


def ip_number(text):
    try:
        return int(ipaddress.IPv4Address(text))
    except ipaddress.AddressValueError as error:
        raise ValueError('Enter a valid IPv4 address.') from error


def row(query, params):
    if any(isinstance(value, int) and not -(2**63) <= value < 2**63 for value in params):
        abort(404)
    result = get_db().execute(query, params).fetchone()
    if result is None:
        abort(404)
    return result


def network_row(network_id):
    return row('SELECT * FROM networks WHERE id = ?', (network_id,))


def address_bounds(network):
    first, last = network['first_ip'], network['last_ip']
    return (first + 1, last - 1) if last - first >= 3 else (first, last)


def address_status(network, ip):
    low, high = address_bounds(network)
    if ip < low:
        return 'Network'
    if ip > high:
        return 'Broadcast'
    return None


@ui.get('/')
def home():
    db = get_db()
    utilization = []
    for network in db.execute('''
        SELECT networks.*,
               (SELECT COUNT(*) FROM addresses WHERE network_id = networks.id) AS assigned,
               EXISTS (SELECT 1 FROM addresses WHERE network_id = networks.id AND default_gateway = 1) AS has_gateway,
               EXISTS (SELECT 1 FROM dhcp_pools WHERE network_id = networks.id) AS has_dhcp
        FROM networks ORDER BY first_ip
    '''):
        low, high = address_bounds(network)
        usable = high - low + 1
        utilization.append(dict(network, usable=usable, unassigned=usable - network['assigned']))
    utilization.sort(key=lambda network: network['assigned'] / network['usable'], reverse=True)
    hosts = db.execute('''
        SELECT COUNT(*) AS total, COUNT(CASE WHEN hypervisor = 1 THEN 1 END) AS hypervisors,
               COUNT(vm_host_id) AS guests FROM hosts
    ''').fetchone()
    ports = db.execute('''
        SELECT COUNT(*) + (SELECT COUNT(*) FROM container_ports) AS total,
               COUNT(CASE WHEN status = 'Open' THEN 1 END) AS open FROM ports
    ''').fetchone()
    return render_template('dashboard.html', view='dashboard', utilization=utilization, hosts=hosts, ports=ports,
                           usable=sum(network['usable'] for network in utilization),
                           assigned=sum(network['assigned'] for network in utilization),
                           gateway_count=sum(network['has_gateway'] for network in utilization),
                           dhcp_count=sum(network['has_dhcp'] for network in utilization))


@ui.get('/networks')
def networks():
    first = get_db().execute('SELECT id FROM networks ORDER BY first_ip LIMIT 1').fetchone()
    if first:
        return redirect(url_for('ui.network', network_id=first['id']))
    return render_template('network.html', view='networks')


@ui.get('/networks/<int:network_id>')
def network(network_id):
    net = network_row(network_id)
    db = get_db()
    end = net['last_ip']
    start = net['first_ip']
    assigned_only = request.args.get('assigned') == '1'
    count = db.execute('SELECT COUNT(*) FROM addresses WHERE network_id = ?', (network_id,)).fetchone()[0]
    total = count if assigned_only else end - start + 1
    pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(pages, max(1, request.args.get('page', 1, type=int)))
    lookup = request.args.get('ip', '').strip()
    if lookup:
        try:
            ip = ip_number(lookup)
            if not start <= ip <= end:
                raise ValueError('That address is outside this subnet.')
            return redirect(url_for('ui.address', network_id=network_id, ip=ip_text(ip),
                                    assigned_page=page if assigned_only else None))
        except ValueError as error:
            flash(str(error), 'error')
    first = start + (page - 1) * PAGE_SIZE
    last = min(end, first + PAGE_SIZE - 1)
    assignment_query = ('SELECT addresses.*, hosts.hostname '
                        'FROM addresses LEFT JOIN hosts ON hosts.id = addresses.host_id WHERE network_id = ?')
    if assigned_only:
        records = db.execute(assignment_query + ' ORDER BY ip LIMIT ? OFFSET ?',
                             (network_id, PAGE_SIZE, (page - 1) * PAGE_SIZE))
    else:
        records = db.execute(assignment_query + ' AND ip BETWEEN ? AND ?', (network_id, first, last))
    assignments = {record['ip']: record for record in records}
    pools = db.execute('SELECT * FROM dhcp_pools WHERE network_id = ? ORDER BY first_ip', (network_id,)).fetchall()
    page_pools = iter(pools)
    pool = next(page_pools, None)
    entries = []
    for ip in assignments if assigned_only else range(first, last + 1):
        while pool and ip > pool['last_ip']:
            pool = next(page_pools, None)
        entries.append((ip, address_status(net, ip), assignments.get(ip), bool(pool and ip >= pool['first_ip'])))
    default = db.execute('SELECT ip FROM addresses WHERE network_id = ? AND default_gateway = 1', (network_id,)).fetchone()
    low, high = address_bounds(net)
    return render_template('network.html', view='networks', net=net, entries=entries, pools=pools,
                           count=count, usable=high - low + 1, page=page, pages=pages, assigned_only=assigned_only,
                           default=default, mask=str(ipaddress.IPv4Network(net['cidr']).netmask))


@ui.get('/networks/<int:network_id>/ip/<ip>')
def address(network_id, ip):
    net = network_row(network_id)
    try:
        number = ip_number(ip)
    except ValueError:
        abort(404)
    if not net['first_ip'] <= number <= net['last_ip']:
        abort(404)
    db = get_db()
    entry = db.execute('SELECT addresses.*, hosts.hostname FROM addresses LEFT JOIN hosts ON hosts.id = addresses.host_id '
                       'WHERE network_id = ? AND ip = ?', (network_id, number)).fetchone()
    assigned_page = request.args.get('assigned_page', type=int)
    if assigned_page and entry:
        preceding = db.execute('SELECT COUNT(*) FROM addresses WHERE network_id = ? AND ip < ?',
                               (network_id, number)).fetchone()[0]
        assigned_page = preceding // PAGE_SIZE + 1
    ports = db.execute('SELECT * FROM ports WHERE network_id = ? AND ip = ? ORDER BY port_start, protocol',
                       (network_id, number)).fetchall()
    pool = db.execute('SELECT * FROM dhcp_pools WHERE network_id = ? AND ? BETWEEN first_ip AND last_ip',
                      (network_id, number)).fetchone()
    virtual_links = db.execute('''
        SELECT virtual_ip_hosts.*, hosts.hostname FROM virtual_ip_hosts
        JOIN hosts ON hosts.id = virtual_ip_hosts.host_id
        WHERE network_id = ? AND ip = ? ORDER BY role DESC, hostname
    ''', (network_id, number)).fetchall() if entry and entry['virtual_name'] else []
    return render_template('address.html', view='networks', net=net, ip=ip, entry=entry, ports=ports,
                           publications=published_ports(db, entry['host_id'], ip=number) if entry and entry['host_id'] else [],
                           virtual_links=virtual_links, vip_roles=VIP_ROLES,
                           hosts=host_list(), reserved=address_status(net, number), pool=pool,
                           assigned_page=assigned_page,
                           page=(number - net['first_ip']) // PAGE_SIZE + 1)


def host_list():
    return get_db().execute('''
        SELECT hosts.*, container_details.host_id IS NOT NULL AS is_container,
               container_details.image, container_details.service_name, container_details.stack_id,
               docker_stacks.name AS stack_name
        FROM hosts LEFT JOIN container_details ON container_details.host_id = hosts.id
        LEFT JOIN docker_stacks ON docker_stacks.id = container_details.stack_id ORDER BY hostname
    ''').fetchall()


def stack_list(db):
    return db.execute('''
        SELECT docker_stacks.*, hosts.hostname AS docker_hostname,
               (SELECT COUNT(*) FROM container_details WHERE stack_id = docker_stacks.id) AS container_count
        FROM docker_stacks JOIN hosts ON hosts.id = docker_stacks.docker_host_id
        ORDER BY docker_stacks.name, hosts.hostname
    ''').fetchall()


def tags_by_host(db):
    tags = defaultdict(list)
    for tag in db.execute('''
        SELECT host_tags.host_id, tags.name FROM host_tags
        JOIN tags ON tags.id = host_tags.tag_id ORDER BY tags.name_key
    '''):
        tags[tag['host_id']].append(tag['name'])
    return tags


@ui.get('/hosts')
@ui.get('/hosts/<int:host_id>')
def hosts(host_id=None):
    db = get_db()
    inventory = host_list()
    host = next((item for item in inventory if item['id'] == host_id), None)
    if host_id is not None and host is None:
        abort(404)
    links = db.execute('SELECT addresses.*, networks.name FROM addresses JOIN networks ON networks.id = addresses.network_id '
                       'WHERE host_id = ? ORDER BY ip', (host_id,)).fetchall() if host else []
    services = db.execute('SELECT ports.* FROM ports JOIN addresses USING (network_id, ip) '
                          'WHERE host_id = ? ORDER BY ports.ip, port_start, protocol', (host_id,)).fetchall() if host else []
    container_ports = db.execute('SELECT * FROM container_ports WHERE container_id = ? ORDER BY container_port, protocol, published_port',
                                 (host_id,)).fetchall() if host and host['is_container'] else []
    virtual_links = db.execute('''
        SELECT virtual_ip_hosts.*, addresses.virtual_name FROM virtual_ip_hosts
        JOIN addresses USING (network_id, ip) WHERE virtual_ip_hosts.host_id = ? ORDER BY ip, role DESC
    ''', (host_id,)).fetchall() if host else []
    tags = tags_by_host(db)
    folders = defaultdict(list)
    untagged = []
    for item in inventory:
        if not tags[item['id']]:
            untagged.append(item)
        for tag in tags[item['id']]:
            folders[tag].append(item)
    host_tags = tags[host_id] if host else []
    available_tags = db.execute('SELECT name, name_key FROM tags ORDER BY name_key').fetchall()
    return render_template('hosts.html', view='hosts', host=host, hosts=inventory, links=links, services=services,
                           container_ports=container_ports,
                           publications=published_ports(db, host_id) if host and host['docker_host'] else [],
                           host_tags=host_tags, folders=sorted(folders.items(), key=lambda group: group[0].casefold()),
                           untagged=untagged, available_tags=available_tags, virtual_links=virtual_links,
                           vip_roles=VIP_ROLES, stacks=stack_list(db))


@ui.get('/containers')
@ui.get('/containers/stacks/<int:stack_id>')
def containers(stack_id=None):
    db = get_db()
    inventory = host_list()
    stacks = stack_list(db)
    stack = next((item for item in stacks if item['id'] == stack_id), None)
    if stack_id is not None and stack is None:
        abort(404)
    members = [item for item in inventory if item['is_container'] and (not stack or item['stack_id'] == stack_id)]
    return render_template('containers.html', view='containers', stacks=stacks, active_stack=stack,
                           members=members, docker_hosts={item['id']: item for item in inventory if item['docker_host']})


def topology_bands(networks, hosts, virtual_ips, connections, vip_links, gateways):
    positions = {network['id']: index for index, network in enumerate(networks)}
    attachments = defaultdict(set)
    for subnet_id, host_id in connections:
        attachments[host_id].add(subnet_id)
    vip_bands = {f"vip-{item['ip']}": item['network_id'] for item in virtual_ips}
    relationship_bands = defaultdict(set)
    for vip_id, host_id, _role in vip_links:
        relationship_bands[host_id].add(vip_bands[vip_id])

    hosts_by_subnet = defaultdict(list)
    for host in hosts:
        host_id = host['id']
        neighbors = attachments[host_id] or relationship_bands[host_id]
        ordered = sorted(neighbors, key=positions.__getitem__)
        # Place a shared host near the middle of the subnets it actually attaches to.
        band = ordered[(len(ordered) - 1) // 2]
        pull = sum(positions[subnet_id] - positions[band] for subnet_id in ordered) / len(ordered)
        hosts_by_subnet[band].append((pull, host_id not in gateways, host['hostname'], host))

    ips_by_subnet = defaultdict(list)
    for item in virtual_ips:
        ips_by_subnet[item['network_id']].append(item)
    return [(network, ips_by_subnet[network['id']],
             [item[3] for item in sorted(hosts_by_subnet[network['id']], key=lambda item: item[:3])])
            for network in networks]


@ui.get('/map')
@ui.get('/map/<int:network_id>')
def network_map(network_id=None):
    db = get_db()
    inventory = {host['id']: host for host in host_list()}
    networks = {net['id']: net for net in db.execute('SELECT * FROM networks ORDER BY first_ip')}
    network = networks.get(network_id)
    if network_id is not None and network is None:
        abort(404)

    mode = 'hosting' if request.args.get('view') == 'hosting' else 'topology'
    tag_options = db.execute('SELECT name, name_key FROM tags ORDER BY name_key').fetchall()
    tag_key = request.args.get('tag')
    tag = next((option for option in tag_options if option['name_key'] == tag_key), None)
    attachments = db.execute('SELECT * FROM addresses ORDER BY network_id, ip').fetchall()
    virtual_ips = {item['ip']: item for item in attachments if item['virtual_name']}
    vip_links = db.execute('SELECT * FROM virtual_ip_hosts ORDER BY ip, role DESC, host_id').fetchall()
    chosen_host = inventory.get(request.args.get('host', type=int))
    chosen_vip = virtual_ips.get(request.args.get('vip', type=int)) if chosen_host is None else None
    chosen_subnet = networks.get(request.args.get('subnet', type=int)) if not (chosen_host or chosen_vip) else None
    focused = chosen_host is not None and request.args.get('focus') == '1'
    state = dict(network_id=network_id, view='hosting' if mode == 'hosting' else None,
                 tag=tag['name_key'] if tag else None, host=chosen_host['id'] if chosen_host else None,
                 subnet=chosen_subnet['id'] if chosen_subnet else None, vip=chosen_vip['ip'] if chosen_vip else None,
                 focus=1 if focused else None)

    def map_url(**changes):
        if {'network_id', 'host', 'subnet'} & changes.keys():
            changes.setdefault('vip', None)
        return url_for('ui.network_map', **(state | changes))

    interfaces = defaultdict(list)
    network_members = defaultdict(set)
    for item in attachments:
        if item['host_id'] is not None:
            interfaces[item['host_id']].append(item)
            network_members[item['network_id']].add(item['host_id'])

    tags = tags_by_host(db)
    tag_matches = set(inventory) if tag is None else {host_id for host_id, names in tags.items() if tag['name'] in names}
    matching = tag_matches if network is None else tag_matches & network_members[network_id]

    parents = {host_id: host['vm_host_id'] or host['docker_host_id'] for host_id, host in inventory.items()}
    children = defaultdict(list)
    bands = []
    graph_vips = []
    graph_vip_links = []
    related_only = set()
    edges = []
    gateways = set()
    selected_path = set()
    if mode == 'hosting':
        def include_ancestors(host_id, visible):
            while host_id is not None and host_id not in visible:
                visible.add(host_id)
                host_id = parents[host_id]

        if chosen_host:
            include_ancestors(chosen_host['id'], selected_path)
        visible = selected_path.copy()
        if focused:
            descendants = defaultdict(list)
            for host_id, parent_id in parents.items():
                descendants[parent_id].append(host_id)
            pending = [chosen_host['id']]
            while pending:
                branch = descendants[pending.pop()]
                visible.update(branch)
                pending.extend(branch)
        else:
            for host_id in matching:
                include_ancestors(host_id, visible)
        for host_id, host in inventory.items():
            if host_id in visible:
                children[parents[host_id]].append(host)
    else:
        scoped_networks = {network_id} if network else set(networks)
        scoped_hosts = {chosen_host['id']} if focused else matching
        connections = set()
        for item in attachments:
            subnet_id, host_id = item['network_id'], item['host_id']
            if subnet_id in scoped_networks and host_id in scoped_hosts:
                connections.add((subnet_id, host_id))
                if item['gateway']:
                    gateways.add(host_id)
        connected_networks = {subnet_id for subnet_id, _ in connections}
        connected_hosts = {host_id for _, host_id in connections}
        relationship_hosts = scoped_hosts if focused else tag_matches
        scoped_links = [link for link in vip_links if link['network_id'] in scoped_networks
                        and link['host_id'] in relationship_hosts]
        linked_ips = {link['ip'] for link in scoped_links}
        graph_vips = [item for item in virtual_ips.values() if item['network_id'] in scoped_networks
                      and ((not tag and not focused) or item['ip'] in linked_ips)]
        connected_networks.update(item['network_id'] for item in graph_vips)

        for link in scoped_links:
            if chosen_host and link['host_id'] != chosen_host['id']:
                continue
            if chosen_vip and link['ip'] != chosen_vip['ip']:
                continue
            if chosen_subnet and link['network_id'] != chosen_subnet['id']:
                continue
            graph_vip_links.append((f"vip-{link['ip']}", link['host_id'], link['role']))
            if link['host_id'] not in connected_hosts:
                related_only.add(link['host_id'])
        graph_networks = [net for net in networks.values() if net['id'] in scoped_networks
                          and ((not tag and not focused) or net['id'] in connected_networks)]
        graph_hosts = [inventory[host_id] for host_id in connected_hosts | related_only]
        bands = topology_bands(graph_networks, graph_hosts, graph_vips, connections, graph_vip_links, gateways)
        edges = sorted(connections)
        edges.extend((item['network_id'], f"vip-{item['ip']}") for item in graph_vips)

    selected_links = [link for link in vip_links if (chosen_host and link['host_id'] == chosen_host['id'])
                      or (chosen_vip and link['ip'] == chosen_vip['ip'])]

    return render_template('map.html', view='map', mode=mode, net=network, map_networks=networks,
                           children=children, tags=tags, tag_options=tag_options, active_tag=tag,
                           chosen_host=chosen_host, chosen_subnet=chosen_subnet, chosen_vip=chosen_vip, focused=focused,
                           matching=matching, selected_path=selected_path, inventory=inventory,
                           interfaces=interfaces, network_members=network_members, bands=bands,
                           graph_vips=graph_vips, virtual_ips=virtual_ips,
                           edges=edges, graph_vip_links=graph_vip_links, related_only=related_only,
                           selected_links=selected_links, vip_roles=VIP_ROLES, gateways=gateways, map_url=map_url)


@ui.get('/users')
def users():
    users = get_db().execute('SELECT id, username, role, enabled FROM users ORDER BY username').fetchall()
    return render_template('admin.html', view='users', users=users)


def backup_filename(prefix):
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    return f'doctrinopolis-{prefix}-{stamp}-{secrets.token_hex(4)}.sqlite3'


@ui.get('/backup')
def backups():
    return render_template('backup.html', view='backup', max_mib=RESTORE_MAX_BYTES // 1024**2)


@ui.post('/backup/download')
def download_backup():
    try:
        with TemporaryDirectory(prefix='doctrinopolis-download-') as directory:
            snapshot = Path(directory) / 'backup.sqlite3'
            copy_database(Path(current_app.config['DATABASE']), snapshot)
            # A file handle keeps the private copy readable for streaming after cleanup on Linux.
            handle = snapshot.open('rb')
            try:
                return send_file(handle, mimetype='application/octet-stream', as_attachment=True,
                                 download_name=backup_filename('backup'), conditional=False)
            except Exception:
                handle.close()
                raise
    except (OSError, ValueError, sqlite3.Error):
        current_app.logger.exception('Could not produce a backup download')
        flash('Could not create a verified backup. Check the server logs for details.', 'error')
        return redirect(url_for('ui.backups'), 303)


@ui.post('/backup/restore')
def restore_backup():
    recovery_copy = None
    try:
        uploaded = request.files.get('backup_file')
        if not uploaded or request.form.get('confirm_restore') != 'yes':
            raise ValueError('Choose a backup file and confirm that it will replace the live inventory.')
        password = request.form.get('current_password', '')
        if len(password) > 256 or not check_password_hash(g.user['password_hash'], password):
            raise ValueError('Current password is incorrect.')

        with TemporaryDirectory(prefix='doctrinopolis-restore-') as directory:
            upload = Path(directory) / 'upload.sqlite3'
            uploaded.save(upload)
            if upload.stat().st_size > RESTORE_MAX_BYTES:
                raise ValueError('The backup is too large for a web restore. Use the command-line restore procedure.')
            with closing(sqlite3.connect(Path(directory) / 'validated.sqlite3')) as staged:
                stage_inventory(upload, staged, SCHEMA)
                database = Path(current_app.config['DATABASE'])
                with get_db() as db:
                    db.execute('BEGIN IMMEDIATE')
                    administrator = signed_in_user(db)
                    if (administrator is None or administrator['role'] != 'admin'
                            or administrator['password_hash'] != g.user['password_hash']):
                        raise ValueError('Your account changed during validation. Sign in again before restoring.')
                    recovery_dir = database.resolve().parent / 'recovery'
                    recovery_dir.mkdir(exist_ok=True, mode=0o700)
                    destination = recovery_dir / backup_filename('before-restore')
                    copy_database(database, destination)
                    recovery_copy = destination.name
                    replace_inventory(staged, db)
                    audit('Restored inventory backup', recovery_copy, actor=administrator['username'])
    except ValueError as error:
        flash(str(error), 'error')
        return redirect(url_for('ui.backups'), 303)
    except (OSError, sqlite3.Error):
        current_app.logger.exception('Could not restore an uploaded backup')
        message = 'Could not restore the backup. The live inventory was not changed.'
        if recovery_copy:
            message += f' The recovery copy is {recovery_copy}.'
        flash(message, 'error')
        return redirect(url_for('ui.backups'), 303)
    session.clear()
    flash(f'Backup restored. Sign in with an account from the backup. The previous database was saved as {recovery_copy}.')
    return redirect(url_for('ui.login'), 303)


@ui.get('/search')
def search():
    query = request.args.get('q', '').strip()
    results = None
    if len(query) > 160:
        flash('Use up to 160 characters for an inventory search.', 'error')
        query = query[:160]
    elif query:
        db = get_db()
        db.create_function('casefold', 1, lambda value: value.casefold() if value is not None else None, deterministic=True)
        text = query.casefold()
        vlan_match = re.fullmatch(r'(?:vlan[\s:#-]*)?([0-9]{1,4})', text)
        vlan = int(vlan_match[1]) if vlan_match else None
        hosts = db.execute('''
            SELECT hosts.id, hostname, description, image, service_name FROM hosts
            LEFT JOIN container_details ON container_details.host_id = hosts.id
            WHERE instr(casefold(hostname), ?) > 0 OR instr(casefold(image), ?) > 0
            OR instr(casefold(service_name), ?) > 0 OR EXISTS (
                SELECT 1 FROM host_tags JOIN tags ON tags.id = host_tags.tag_id
                WHERE host_tags.host_id = hosts.id AND instr(tags.name_key, ?) > 0
            ) ORDER BY hostname LIMIT 51
        ''', (text, text, text, text)).fetchall()
        stacks = db.execute('''
            SELECT docker_stacks.id, name, hosts.hostname FROM docker_stacks
            JOIN hosts ON hosts.id = docker_stacks.docker_host_id
            WHERE instr(casefold(name), ?) > 0 ORDER BY name, hostname LIMIT 51
        ''', (text,)).fetchall()
        networks = db.execute('''
            SELECT id, name, cidr, vlan_id FROM networks
            WHERE instr(casefold(name), ?) > 0 OR instr(cidr, ?) > 0 OR vlan_id = ?
            ORDER BY first_ip LIMIT 51
        ''', (text, text, vlan)).fetchall()
        virtual_ips = db.execute('''
            SELECT addresses.ip, addresses.network_id, virtual_name, networks.name FROM addresses
            JOIN networks ON networks.id = addresses.network_id
            WHERE instr(casefold(virtual_name), ?) > 0 ORDER BY addresses.ip LIMIT 51
        ''', (text,)).fetchall()
        try:
            number = ip_number(query)
        except ValueError:
            ip_result = None
        else:
            ip_result = db.execute('''
                SELECT networks.id, networks.name, addresses.ip, hosts.hostname, addresses.virtual_name
                FROM networks LEFT JOIN addresses ON addresses.network_id = networks.id AND addresses.ip = ?
                LEFT JOIN hosts ON hosts.id = addresses.host_id WHERE ? BETWEEN first_ip AND last_ip
            ''', (number, number)).fetchone()
        results = dict(ip=ip_result, hosts=hosts, stacks=stacks, networks=networks, virtual_ips=virtual_ips)
    return render_template('search.html', view='search', query=query, results=results)


@ui.get('/audit')
def audit_log():
    db = get_db()
    pages = max(1, (db.execute('SELECT COUNT(*) FROM audit').fetchone()[0] + PAGE_SIZE - 1) // PAGE_SIZE)
    page = min(pages, max(1, request.args.get('page', 1, type=int)))
    events = db.execute('SELECT * FROM audit ORDER BY id DESC LIMIT ? OFFSET ?',
                        (PAGE_SIZE, (page - 1) * PAGE_SIZE)).fetchall()
    return render_template('admin.html', view='audit', events=events, page=page, pages=pages)


@ui.app_context_processor
def navigation():
    if not g.get('user'):
        return {}
    networks = get_db().execute('SELECT id, name, cidr FROM networks ORDER BY first_ip').fetchall()
    return {'networks': networks, 'admin': g.user['role'] == 'admin'}


def id_field(name):
    value = request.form.get(name, '')
    if not value:
        return None
    if not re.fullmatch(r'[0-9]{1,18}', value) or int(value) == 0:
        raise ValueError('Invalid record selection.')
    return int(value)


def cidr_field():
    value = field('subnet', 40, required=True)
    match = re.fullmatch(r'([^/\s]+)(?:\s*/\s*|\s+)([^/\s]+)', value)
    if not match:
        raise ValueError('Enter an address and CIDR prefix or dotted subnet mask.')
    address, mask = match.groups()
    try:
        if '.' in mask:
            bits = f'{ip_number(mask):032b}'
            if '01' in bits:
                raise ValueError
            mask = str(bits.count('1'))
        if not re.fullmatch(r'[0-9]{1,2}', mask):
            raise ValueError
        return ipaddress.IPv4Network(f'{address}/{mask}', strict=False)
    except ValueError as error:
        raise ValueError('Enter a valid IPv4 address and contiguous subnet mask or prefix.') from error


def change_network(db, remove):
    network_id = id_field('network_id')
    old = network_row(network_id) if network_id else None
    if remove:
        if not old:
            abort(404)
        if db.execute('SELECT 1 FROM addresses WHERE network_id = ?', (network_id,)).fetchone():
            raise ValueError('Unassign the addresses before deleting this subnet.')
        db.execute('DELETE FROM networks WHERE id = ?', (network_id,))
        audit('Deleted subnet', f'{old["name"]} ({old["cidr"]})')
        return url_for('ui.networks')
    name, description = field('name', 80, required=True), field('description')
    vlan_id = old['vlan_id'] if old else None
    if 'vlan_id' in request.form:
        value = request.form['vlan_id'].strip()
        if value and (not re.fullmatch(r'[0-9]{1,4}', value) or not 1 <= int(value) <= 4094):
            raise ValueError('Enter a VLAN ID from 1 to 4094, or leave the field blank.')
        vlan_id = int(value) if value else None
    if old:
        db.execute('UPDATE networks SET name = ?, description = ?, vlan_id = ? WHERE id = ?',
                   (name, description, vlan_id, network_id))
        audit('Updated subnet', f'{name} ({old["cidr"]})')
    else:
        subnet = cidr_field()
        first, last = int(subnet.network_address), int(subnet.broadcast_address)
        overlap = db.execute('SELECT cidr FROM networks WHERE first_ip <= ? AND last_ip >= ?', (last, first)).fetchone()
        if overlap:
            raise ValueError(f'This subnet overlaps {overlap["cidr"]}.')
        network_id = db.execute('INSERT INTO networks (name, description, cidr, first_ip, last_ip, vlan_id) '
                                'VALUES (?, ?, ?, ?, ?, ?)', (name, description, str(subnet), first, last, vlan_id)).lastrowid
        audit('Created subnet', f'{name} ({subnet})')
    return url_for('ui.network', network_id=network_id)


def change_pool(db, remove):
    net = network_row(id_field('network_id'))
    pool_id = id_field('record_id')
    old = row('SELECT * FROM dhcp_pools WHERE network_id = ? AND id = ?', (net['id'], pool_id)) if pool_id else None
    if remove:
        if not old:
            abort(404)
        first, last = old['first_ip'], old['last_ip']
        db.execute('DELETE FROM dhcp_pools WHERE id = ?', (pool_id,))
        action = 'Deleted DHCP range'
    else:
        first, last = ip_number(field('first_ip')), ip_number(field('last_ip'))
        low, high = address_bounds(net)
        if not low <= first <= last <= high:
            raise ValueError('The DHCP range must be ordered and within the usable addresses of this subnet.')
        if db.execute('SELECT 1 FROM dhcp_pools WHERE network_id = ? AND first_ip <= ? AND last_ip >= ? AND id != ?',
                      (net['id'], last, first, pool_id or 0)).fetchone():
            raise ValueError('This overlaps an existing DHCP range.')
        description = field('description')
        if old:
            db.execute('UPDATE dhcp_pools SET first_ip = ?, last_ip = ?, description = ? WHERE id = ?',
                       (first, last, description, pool_id))
        else:
            db.execute('INSERT INTO dhcp_pools (network_id, first_ip, last_ip, description) VALUES (?, ?, ?, ?)',
                       (net['id'], first, last, description))
        action = 'Updated DHCP range' if old else 'Created DHCP range'
    audit(action, f'{ip_text(first)}–{ip_text(last)} ({net["cidr"]})')
    return url_for('ui.network', network_id=net['id'], _anchor='dhcp')


def hostname_field(name):
    hostname = field(name, 253, required=True)
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]*', hostname):
        raise ValueError('Use letters, digits, dots, underscores or hyphens in the hostname.')
    return hostname


def update_host_tags(db, host_id):
    selected = set(request.form.getlist('existing_tags'))
    names = {}
    for raw in field('tags', 512).split(','):
        name = ' '.join(raw.split())
        if len(name) > 40:
            raise ValueError('Use up to 40 characters per tag.')
        if name:
            names.setdefault(name.casefold(), name)
    keys = selected | names.keys()
    if len(keys) > 12:
        raise ValueError('Use up to 12 tags per host.')
    for key in selected:
        if not db.execute('SELECT 1 FROM tags WHERE name_key = ?', (key,)).fetchone():
            raise ValueError('A selected tag is no longer available. Select it again or enter a new tag.')
    db.executemany('INSERT OR IGNORE INTO tags (name, name_key) VALUES (?, ?)',
                   ((name, key) for key, name in names.items()))
    db.execute('DELETE FROM host_tags WHERE host_id = ?', (host_id,))
    db.executemany('INSERT INTO host_tags (host_id, tag_id) SELECT ?, id FROM tags WHERE name_key = ?',
                   ((host_id, key) for key in keys))


def change_host(db, remove):
    host_id = id_field('host_id')
    old = row('SELECT * FROM hosts WHERE id = ?', (host_id,)) if host_id else None
    details = db.execute('SELECT * FROM container_details WHERE host_id = ?', (host_id,)).fetchone() if old else None
    owns_stacks = old and db.execute('SELECT 1 FROM docker_stacks WHERE docker_host_id = ?', (host_id,)).fetchone()
    if remove:
        if not old:
            abort(404)
        if owns_stacks:
            raise ValueError('Move or delete this Docker host’s stacks before deleting it.')
        if (db.execute('SELECT 1 FROM addresses WHERE host_id = ?', (host_id,)).fetchone()
                or db.execute('SELECT 1 FROM hosts WHERE vm_host_id = ? OR docker_host_id = ?',
                              (host_id, host_id)).fetchone()):
            raise ValueError('Unassign this host’s addresses, VM guests and containers before deleting it.')
        db.execute('DELETE FROM hosts WHERE id = ?', (host_id,))
        audit('Deleted container' if details else 'Deleted host', old['hostname'])
        return url_for('ui.containers' if details else 'ui.hosts')

    hostname = hostname_field('hostname')
    hypervisor = 'hypervisor' in request.form
    docker_host = 'docker_host' in request.form
    vm_host_id = id_field('vm_host_id')
    docker_host_id = id_field('docker_host_id')
    stack_id = id_field('stack_id') if 'stack_id' in request.form else (details['stack_id'] if details else None)
    if stack_id:
        stack = row('SELECT * FROM docker_stacks WHERE id = ?', (stack_id,))
        if docker_host_id and docker_host_id != stack['docker_host_id']:
            raise ValueError('Select a stack on the same Docker host as the container.')
        docker_host_id = stack['docker_host_id']
    is_container = bool(details or 'is_container' in request.form or docker_host_id)
    if vm_host_id and docker_host_id:
        raise ValueError('Select either a VM host or a Docker host for this machine.')
    if is_container and vm_host_id:
        raise ValueError('A container can select a Docker host or stack. Set the VM host on the machine that runs Docker.')
    if old and not hypervisor and db.execute('SELECT 1 FROM hosts WHERE vm_host_id = ?', (host_id,)).fetchone():
        raise ValueError('Reassign this hypervisor’s guests before turning off its hypervisor flag.')
    if old and not docker_host and db.execute('SELECT 1 FROM hosts WHERE docker_host_id = ?', (host_id,)).fetchone():
        raise ValueError('Reassign the containers before turning off the Docker host flag.')
    if owns_stacks and not docker_host:
        raise ValueError('Move or delete the stacks before turning off the Docker host flag.')
    parent_id = vm_host_id or docker_host_id
    if parent_id:
        parent = row('SELECT * FROM hosts WHERE id = ?', (parent_id,))
        if vm_host_id and not parent['hypervisor']:
            raise ValueError('Select a host marked as a hypervisor.')
        if docker_host_id and not parent['docker_host']:
            raise ValueError('Select a host marked as a Docker host.')
        while parent:
            if parent['id'] == host_id:
                raise ValueError('This host selection would create a cycle.')
            parent = db.execute('SELECT * FROM hosts WHERE id = ?', (parent['vm_host_id'] or parent['docker_host_id'],)).fetchone()
    if db.execute('SELECT 1 FROM hosts WHERE hostname = ? AND id != ?', (hostname, host_id or 0)).fetchone():
        raise ValueError('That hostname is already in use.')
    if details and old['docker_host_id'] != docker_host_id:
        for port in db.execute('SELECT * FROM container_ports WHERE container_id = ?', (host_id,)):
            check_publication(db, host_id, docker_host_id, port['protocol'], port['published_port'], port['bind_ip'],
                              record_id=port['id'])
    values = (hostname, field('description'), hypervisor, vm_host_id, docker_host, docker_host_id)
    if old:
        db.execute('UPDATE hosts SET hostname = ?, description = ?, hypervisor = ?, vm_host_id = ?, '
                   'docker_host = ?, docker_host_id = ? WHERE id = ?',
                   (*values, host_id))
    else:
        host_id = db.execute('INSERT INTO hosts (hostname, description, hypervisor, vm_host_id, docker_host, docker_host_id) '
                             'VALUES (?, ?, ?, ?, ?, ?)',
                             values).lastrowid
    if is_container:
        image = field('image') if 'image' in request.form else (details['image'] if details else '')
        service = field('service_name', 80) if 'service_name' in request.form else (details['service_name'] if details else '')
        db.execute('''
            INSERT INTO container_details (host_id, stack_id, image, service_name) VALUES (?, ?, ?, ?)
            ON CONFLICT(host_id) DO UPDATE SET stack_id = excluded.stack_id, image = excluded.image,
                service_name = excluded.service_name
        ''', (host_id, stack_id, image, service))
    update_host_tags(db, host_id)
    audit(f'{"Updated" if old else "Created"} {"container" if is_container else "host"}', hostname)
    return url_for('ui.hosts', host_id=host_id)


def change_stack(db, remove):
    stack_id = id_field('stack_id')
    old = row('SELECT * FROM docker_stacks WHERE id = ?', (stack_id,)) if stack_id else None
    has_members = old and db.execute('SELECT 1 FROM container_details WHERE stack_id = ?', (stack_id,)).fetchone()
    if remove:
        if not old:
            abort(404)
        if has_members:
            raise ValueError('Move the containers out of this stack before deleting it.')
        db.execute('DELETE FROM docker_stacks WHERE id = ?', (stack_id,))
        audit('Deleted Docker stack', old['name'])
        return url_for('ui.containers')

    name = field('name', 80, required=True)
    description = field('description')
    docker_host_id = id_field('docker_host_id')
    if not docker_host_id:
        raise ValueError('Select a Docker host for this stack.')
    host = row('SELECT hostname, docker_host FROM hosts WHERE id = ?', (docker_host_id,))
    if not host['docker_host']:
        raise ValueError('Select a host marked as running Docker.')
    if has_members and old['docker_host_id'] != docker_host_id:
        raise ValueError('Move the containers out of this stack before changing its Docker host.')
    if db.execute('SELECT 1 FROM docker_stacks WHERE id != ? AND docker_host_id = ? AND name = ?',
                  (stack_id or 0, docker_host_id, name)).fetchone():
        raise ValueError('That stack name is already used on this Docker host.')
    if old:
        db.execute('UPDATE docker_stacks SET docker_host_id = ?, name = ?, description = ? WHERE id = ?',
                   (docker_host_id, name, description, stack_id))
    else:
        stack_id = db.execute('INSERT INTO docker_stacks (docker_host_id, name, description) VALUES (?, ?, ?)',
                              (docker_host_id, name, description)).lastrowid
    audit('Updated Docker stack' if old else 'Created Docker stack', f'{name} ({host["hostname"]})')
    return url_for('ui.containers', stack_id=stack_id)


def selected_ip():
    net = network_row(id_field('network_id'))
    ip = ip_number(field('ip'))
    if not net['first_ip'] <= ip <= net['last_ip'] or address_status(net, ip):
        raise ValueError('Select a usable address in this subnet.')
    return net['id'], ip


def check_docker_bindings(db, ip, old):
    if (old and old['host_id'] is not None and not ipaddress.IPv4Address(ip).is_loopback and db.execute('''
            SELECT 1 FROM container_ports JOIN hosts ON hosts.id = container_id
            WHERE hosts.docker_host_id = ? AND bind_ip = ?
        ''', (old['host_id'], ip)).fetchone()):
        raise ValueError('Change any container ports bound to this IP before reassigning or removing it.')


def change_address(db, remove):
    network_id, ip = selected_ip()
    old = db.execute('SELECT * FROM addresses WHERE network_id = ? AND ip = ?', (network_id, ip)).fetchone()
    if remove:
        if not old:
            abort(404)
        check_docker_bindings(db, ip, old)
        db.execute('DELETE FROM addresses WHERE network_id = ? AND ip = ?', (network_id, ip))
        audit('Removed virtual IP and its records' if old['virtual_name'] else 'Unassigned address and removed its port records',
              ip_text(ip))
    else:
        host_id = id_field('host_id')
        new_hostname = field('new_hostname', 253)
        virtual_name = None
        if request.form.get('assignment_type') == 'virtual':
            if host_id or new_hostname:
                raise ValueError('A virtual IP cannot be assigned to a host.')
            virtual_name = field('virtual_name', 80, required=True)
            label = virtual_name
        elif bool(host_id) == bool(new_hostname):
            raise ValueError('Select an existing host or enter a new hostname.')
        elif host_id:
            host = row('SELECT hostname FROM hosts WHERE id = ?', (host_id,))
            label = host['hostname']
        else:
            label = hostname_field('new_hostname')
            if db.execute('SELECT 1 FROM hosts WHERE hostname = ?', (label,)).fetchone():
                raise ValueError('That hostname already exists. Select it from the host list.')
            host_id = db.execute('INSERT INTO hosts (hostname) VALUES (?)', (label,)).lastrowid
            audit('Created host', label)
        default = 'default_gateway' in request.form
        gateway = default or 'gateway' in request.form
        if default and db.execute('SELECT 1 FROM addresses WHERE network_id = ? AND default_gateway = 1 AND ip != ?',
                                  (network_id, ip)).fetchone():
            raise ValueError('Clear the subnet’s current default gateway first.')
        if old and old['host_id'] != host_id and db.execute(
                'SELECT 1 FROM ports WHERE network_id = ? AND ip = ?', (network_id, ip)).fetchone():
            raise ValueError('Remove this address’s port records before changing its owner or assignment type.')
        if old and old['virtual_name'] and host_id and db.execute(
                'SELECT 1 FROM virtual_ip_hosts WHERE network_id = ? AND ip = ?', (network_id, ip)).fetchone():
            raise ValueError('Remove the linked hosts before converting this virtual IP to a host address.')
        if old and old['host_id'] != host_id:
            check_docker_bindings(db, ip, old)
        db.execute(
            'INSERT INTO addresses (network_id, ip, host_id, virtual_name, interface, description, gateway, default_gateway) '
            'VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(network_id, ip) DO UPDATE SET host_id = excluded.host_id, '
            'virtual_name = excluded.virtual_name, interface = excluded.interface, description = excluded.description, gateway = excluded.gateway, '
            'default_gateway = excluded.default_gateway',
            (network_id, ip, host_id, virtual_name, field('interface', 64), field('description'), gateway, default),
        )
        address_type = 'virtual IP' if virtual_name else 'address'
        audit(f'{"Updated" if old else "Assigned"} {address_type}', f'{ip_text(ip)} ({label})')
    return url_for('ui.address', network_id=network_id, ip=ip_text(ip),
                   assigned_page=request.form.get('assigned_page', type=int))


def change_virtual_link(db, remove):
    network_id, ip = selected_ip()
    virtual_ip = row('SELECT virtual_name FROM addresses WHERE network_id = ? AND ip = ? AND virtual_name IS NOT NULL',
                     (network_id, ip))
    host_id = id_field('host_id')
    if host_id is None:
        raise ValueError('Select a host to link.')
    host = row('SELECT hostname FROM hosts WHERE id = ?', (host_id,))
    role = field('role')
    if role not in VIP_ROLES:
        raise ValueError('Select a valid relationship.')
    values = (network_id, ip, host_id, role)
    if remove:
        result = db.execute('DELETE FROM virtual_ip_hosts WHERE network_id = ? AND ip = ? AND host_id = ? AND role = ?', values)
        action = 'Removed virtual IP link'
    else:
        result = db.execute('INSERT OR IGNORE INTO virtual_ip_hosts (network_id, ip, host_id, role) VALUES (?, ?, ?, ?)', values)
        action = 'Added virtual IP link'
    if result.rowcount:
        audit(action, f'{virtual_ip["virtual_name"]} ({ip_text(ip)}) · {host["hostname"]} · {VIP_ROLES[role]}')
    return url_for('ui.address', network_id=network_id, ip=ip_text(ip),
                   assigned_page=request.form.get('assigned_page', type=int), _anchor='linked-hosts')


def change_port(db, remove):
    network_id, ip = selected_ip()
    row('SELECT 1 FROM addresses WHERE network_id = ? AND ip = ?', (network_id, ip))
    port_id = id_field('record_id')
    old = row('SELECT * FROM ports WHERE network_id = ? AND ip = ? AND id = ?', (network_id, ip, port_id)) if port_id else None
    if remove:
        if not old:
            abort(404)
        first, last, protocol = old['port_start'], old['port_end'], old['protocol']
        db.execute('DELETE FROM ports WHERE id = ?', (port_id,))
        action = 'Deleted port record'
    else:
        match = re.fullmatch(r'([0-9]{1,5})(?:\s*-\s*([0-9]{1,5}))?', field('port', 20))
        if not match:
            raise ValueError('Enter a port number or a range such as 8000-8010.')
        first, last = int(match[1]), int(match[2] or match[1])
        protocol, status = field('protocol'), field('status')
        if not 1 <= first <= last <= 65535 or protocol not in ('TCP', 'UDP') or status not in ('Open', 'Closed', 'Unknown'):
            raise ValueError('Enter a valid port range, protocol and status.')
        if db.execute('SELECT 1 FROM ports WHERE network_id = ? AND ip = ? AND protocol = ? '
                      'AND port_start <= ? AND port_end >= ? AND id != ?',
                      (network_id, ip, protocol, last, first, port_id or 0)).fetchone():
            raise ValueError('This overlaps a port record for the same protocol.')
        values = (first, last, protocol, status, field('description'))
        if old:
            db.execute('UPDATE ports SET port_start = ?, port_end = ?, protocol = ?, status = ?, description = ? WHERE id = ?',
                       (*values, port_id))
        else:
            db.execute('INSERT INTO ports (port_start, port_end, protocol, status, description, network_id, ip) '
                       'VALUES (?, ?, ?, ?, ?, ?, ?)', (*values, network_id, ip))
        action = 'Updated port record' if old else 'Created port record'
    span = str(first) if first == last else f'{first}-{last}'
    audit(action, f'{ip_text(ip)} · {protocol} {span}')
    return url_for('ui.address', network_id=network_id, ip=ip_text(ip),
                   assigned_page=request.form.get('assigned_page', type=int), _anchor='ports')


def port_number_field(name, *, required=False):
    value = field(name, 5, required=required)
    if not value:
        return None
    if not re.fullmatch(r'[0-9]+', value) or not 1 <= int(value) <= 65535:
        raise ValueError(f'Enter a {name.replace("_", " ")} from 1 to 65535.')
    return int(value)


def change_container_port(db, remove):
    container_id = id_field('host_id')
    container = row('SELECT hostname, docker_host_id FROM hosts JOIN container_details ON host_id = hosts.id '
                    'WHERE hosts.id = ?', (container_id,))
    port_id = id_field('record_id')
    old = row('SELECT * FROM container_ports WHERE container_id = ? AND id = ?', (container_id, port_id)) if port_id else None
    if remove:
        if old is None:
            abort(404)
        db.execute('DELETE FROM container_ports WHERE id = ?', (port_id,))
        protocol, internal, published = old['protocol'], old['container_port'], old['published_port']
    else:
        protocol = field('protocol')
        if protocol not in ('TCP', 'UDP'):
            raise ValueError('Select TCP or UDP.')
        internal = port_number_field('container_port', required=True)
        published = port_number_field('published_port')
        bind = field('bind_ip', 15)
        if bind and published is None:
            raise ValueError('A bind IP requires a published port.')
        bind_ip = (ip_number(bind) or None) if bind else None
        if db.execute('''
            SELECT 1 FROM container_ports WHERE container_id = ? AND protocol = ? AND container_port = ?
                AND published_port IS ? AND bind_ip IS ? AND id != ?
        ''', (container_id, protocol, internal, published, bind_ip, port_id or 0)).fetchone():
            raise ValueError('This container port entry already exists.')
        check_publication(db, container_id, container['docker_host_id'], protocol, published, bind_ip, record_id=port_id)
        values = (protocol, internal, published, bind_ip, field('description'))
        if old:
            db.execute('UPDATE container_ports SET protocol = ?, container_port = ?, published_port = ?, '
                       'bind_ip = ?, description = ? WHERE id = ?', (*values, port_id))
        else:
            db.execute('INSERT INTO container_ports (protocol, container_port, published_port, bind_ip, description, '
                       'container_id) VALUES (?, ?, ?, ?, ?, ?)', (*values, container_id))
    action = 'Deleted' if remove else ('Updated' if old else 'Recorded')
    mapping = f' (host port {published})' if published is not None else ''
    audit(f'{action} container port', f'{container["hostname"]} · {protocol} {internal}{mapping}')
    return url_for('ui.hosts', host_id=container_id, _anchor='container-ports')


def change_user(db, _remove):
    operation = request.form.get('operation', 'create')
    if operation == 'create':
        name = add_user(field('role'))
        audit('Created user', name)
        return url_for('ui.users')

    user = row('SELECT id, username, role, enabled FROM users WHERE id = ?', (id_field('user_id'),))
    if operation == 'reset-password':
        if user['id'] == g.user['id']:
            raise ValueError('Use My account to change your own password.')
        replace_password(db, user['id'], new_password_hash())
        audit('Reset password', user['username'])
    elif operation in ('enable', 'disable'):
        enabled = operation == 'enable'
        if not enabled and user['role'] == 'admin' and not db.execute(
                "SELECT 1 FROM users WHERE role = 'admin' AND enabled = 1 AND id != ?", (user['id'],)).fetchone():
            raise ValueError('At least one administrator must remain enabled.')
        if enabled != bool(user['enabled']):
            db.execute('UPDATE users SET enabled = ? WHERE id = ?', (enabled, user['id']))
            if not enabled:
                db.execute('DELETE FROM login_sessions WHERE user_id = ?', (user['id'],))
            audit('Enabled user' if enabled else 'Disabled user', user['username'])
    else:
        abort(404)
    return url_for('ui.users')


@ui.post('/change/<kind>')
def change(kind):
    handlers = {'network': change_network, 'pool': change_pool, 'host': change_host, 'stack': change_stack,
                'address': change_address, 'virtual-link': change_virtual_link, 'port': change_port,
                'container-port': change_container_port, 'user': change_user}
    if kind not in handlers:
        abort(404)
    try:
        with get_db() as db:
            db.execute('BEGIN IMMEDIATE')
            g.user = signed_in_user(db)
            if g.user is None:
                return redirect(url_for('ui.login'), 303)
            if g.user['role'] != 'admin':
                abort(403)
            destination = handlers[kind](db, request.form.get('operation') == 'delete')
        flash('Changes saved.')
    except ValueError as error:
        flash(str(error), 'error')
        destination = request.form.get('return_to', '')
        if not destination.startswith('/') or destination.startswith('//') or '\\' in destination or any(
                ord(char) < 32 for char in destination):
            destination = url_for('ui.home')
    return redirect(destination, 303)
