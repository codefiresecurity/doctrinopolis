"""Validate uploaded backups and copy their inventory into the current schema."""

import ipaddress
import sqlite3
from contextlib import closing

from container_ports import check_publication

# Parent tables precede their dependents. Session tokens and local settings are installation-specific.
CONTAINER_TABLES = ('docker_stacks', 'container_details')
INVENTORY_TABLES = ('users', 'networks', 'hosts', *CONTAINER_TABLES, 'container_ports', 'tags', 'host_tags', 'addresses',
                    'virtual_ip_hosts', 'dhcp_pools', 'ports', 'audit')
BACKUP_TABLES = set(INVENTORY_TABLES) | {'settings', 'login_sessions'}
COLUMN_TYPES = {'INTEGER': int, 'TEXT': str}


def backfill_containers(db):
    db.execute('''
        INSERT OR IGNORE INTO container_details (host_id)
        SELECT id FROM hosts WHERE docker_host_id IS NOT NULL
    ''')


def copy_inventory(source, target, *, tables=INVENTORY_TABLES, validate_types=False):
    for table in tables:
        columns = target.execute(f'PRAGMA table_info({table})').fetchall()
        names = ', '.join(f'"{column[1]}"' for column in columns)
        placeholders = ', '.join('?' for _ in columns)
        rows = source.execute(f'SELECT {names} FROM "{table}"')
        if validate_types:
            rows = typed_rows(rows, [COLUMN_TYPES[column[2]] for column in columns], table)
        target.executemany(f'INSERT INTO "{table}" ({names}) VALUES ({placeholders})', rows)


def typed_rows(rows, types, table):
    for row in rows:
        if any(value is not None and type(value) is not kind for value, kind in zip(row, types)):
            raise ValueError(f'The backup contains an invalid value in {table}.')
        yield row


def stage_inventory(upload, stage, schema):
    stage.executescript(schema)
    with closing(sqlite3.connect(upload.as_uri() + '?mode=ro&immutable=1', uri=True)) as source:
        source.execute('PRAGMA trusted_schema = OFF')
        tables = {name: kind for scope, name, kind, *_ in source.execute('PRAGMA table_list')
                  if scope == 'main' and not name.startswith('sqlite_')}
        before_ports = BACKUP_TABLES - {'container_ports'}
        supported = (BACKUP_TABLES, before_ports, before_ports.difference(CONTAINER_TABLES))
        if not any(tables == dict.fromkeys(names, 'table') for names in supported) or source.execute(
                "SELECT 1 FROM sqlite_schema WHERE type = 'trigger' LIMIT 1").fetchone():
            raise ValueError('Choose a compatible Doctrinopolis backup.')
        inventory = tuple(table for table in INVENTORY_TABLES if table in tables)
        for table in inventory:
            expected = {column[1] for column in stage.execute(f'PRAGMA table_info({table})')}
            actual = {column[1] for column in source.execute(f'PRAGMA table_xinfo({table})') if column[6] == 0}
            if expected != actual:
                raise ValueError('Choose a Doctrinopolis backup with the current inventory schema.')
        if source.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
            raise ValueError('The backup failed its SQLite integrity check.')
        with stage:
            stage.execute('BEGIN')
            stage.execute('PRAGMA defer_foreign_keys = ON')
            copy_inventory(source, stage, tables=inventory, validate_types=True)
            if 'container_details' not in tables:
                backfill_containers(stage)
            validate_inventory(stage)


def validate_inventory(db):
    if db.execute('PRAGMA foreign_key_check').fetchone():
        raise ValueError('The backup contains broken record references.')
    if not db.execute("SELECT 1 FROM users WHERE role = 'admin' AND enabled = 1 LIMIT 1").fetchone():
        raise ValueError('The backup must contain at least one enabled administrator.')

    previous_end = -1
    for cidr, start, end in db.execute('SELECT cidr, first_ip, last_ip FROM networks ORDER BY first_ip'):
        network = ipaddress.IPv4Network(cidr)
        if start <= previous_end or (start, end) != (int(network.network_address), int(network.broadcast_address)):
            raise ValueError('The backup contains inconsistent or overlapping subnets.')
        previous_end = end
    if db.execute('''
        SELECT 1 FROM addresses JOIN networks ON addresses.network_id = networks.id
        WHERE ip < first_ip OR ip > last_ip
           OR (last_ip - first_ip > 1 AND ip IN (first_ip, last_ip))
    ''').fetchone():
        raise ValueError('The backup contains an address outside its usable subnet range.')
    if db.execute('''
        SELECT 1 FROM dhcp_pools JOIN networks ON dhcp_pools.network_id = networks.id
        WHERE dhcp_pools.first_ip < networks.first_ip OR dhcp_pools.last_ip > networks.last_ip
           OR (networks.last_ip - networks.first_ip > 1 AND
               (dhcp_pools.first_ip = networks.first_ip OR dhcp_pools.last_ip = networks.last_ip))
    ''').fetchone():
        raise ValueError('The backup contains a DHCP range outside its usable subnet range.')
    if db.execute('''
        SELECT 1 FROM virtual_ip_hosts JOIN addresses USING (network_id, ip) WHERE virtual_name IS NULL
    ''').fetchone():
        raise ValueError('The backup links a virtual IP relationship to an ordinary address.')
    if db.execute('''
        SELECT 1 FROM docker_stacks JOIN hosts ON hosts.id = docker_stacks.docker_host_id
        WHERE hosts.docker_host != 1
    ''').fetchone():
        raise ValueError('The backup assigns a stack to a host that does not run Docker.')
    if db.execute('''
        SELECT 1 FROM container_details JOIN hosts ON hosts.id = container_details.host_id
        LEFT JOIN docker_stacks ON docker_stacks.id = container_details.stack_id
        WHERE hosts.vm_host_id IS NOT NULL
           OR (container_details.stack_id IS NOT NULL AND hosts.docker_host_id IS NOT docker_stacks.docker_host_id)
    ''').fetchone():
        raise ValueError('The backup contains inconsistent container placement.')
    if db.execute('''
        SELECT 1 FROM hosts LEFT JOIN container_details ON container_details.host_id = hosts.id
        WHERE hosts.docker_host_id IS NOT NULL AND container_details.host_id IS NULL
    ''').fetchone():
        raise ValueError('The backup is missing details for a Docker container.')
    for port_id, container_id, host_id, protocol, port, ip in db.execute('''
        SELECT container_ports.id, container_id, docker_host_id, protocol, published_port, bind_ip
        FROM container_ports JOIN hosts ON hosts.id = container_id WHERE published_port IS NOT NULL
    '''):
        check_publication(db, container_id, host_id, protocol, port, ip, record_id=port_id)

    hosts = {item[0]: item for item in db.execute('SELECT id, vm_host_id, docker_host_id, hypervisor, docker_host FROM hosts')}
    visited = set()
    for host_id, vm, docker, *_ in hosts.values():
        if (vm is not None and not hosts[vm][3]) or (docker is not None and not hosts[docker][4]):
            raise ValueError('The backup assigns a workload to an incompatible host.')
        chain = set()
        parent = host_id
        while parent is not None and parent not in visited:
            if parent in chain:
                raise ValueError('The backup contains a circular hosting relationship.')
            chain.add(parent)
            _, vm, docker, *_ = hosts[parent]
            parent = vm if vm is not None else docker
        visited.update(chain)


def replace_inventory(source, target):
    target.execute('PRAGMA defer_foreign_keys = ON')
    target.execute('DELETE FROM login_sessions')
    for table in reversed(INVENTORY_TABLES):
        target.execute(f'DELETE FROM "{table}"')
    copy_inventory(source, target)
