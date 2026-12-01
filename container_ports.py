"""Inventory queries and validation for Docker port publications."""

from ipaddress import IPv4Address


def check_publication(db, container_id, docker_host_id, protocol, published_port, bind_ip, *, record_id=None):
    if published_port is None:
        return
    if bind_ip is not None and not IPv4Address(bind_ip).is_loopback and not db.execute(
            'SELECT 1 FROM addresses WHERE host_id = ? AND ip = ?', (docker_host_id, bind_ip)).fetchone():
        raise ValueError('The bind IP must be assigned to the Docker host, or be a loopback address.')
    conflict = db.execute('''
        SELECT hosts.hostname FROM container_ports JOIN hosts ON hosts.id = container_ports.container_id
        WHERE (hosts.docker_host_id = ? OR container_id = ?) AND container_ports.id != ?
          AND published_port = ? AND protocol = ? AND (bind_ip IS NULL OR ? IS NULL OR bind_ip = ?)
        LIMIT 1
    ''', (docker_host_id, container_id, record_id or 0, published_port, protocol, bind_ip, bind_ip)).fetchone()
    if conflict:
        raise ValueError(f'{protocol} port {published_port} overlaps a publication by {conflict[0]}.')


def published_ports(db, host_id, *, ip=None):
    query = '''
        SELECT container_ports.*, hosts.hostname FROM container_ports
        JOIN hosts ON hosts.id = container_ports.container_id
        WHERE hosts.docker_host_id = ? AND published_port IS NOT NULL
    '''
    params = (host_id,)
    if ip is not None:
        query += ' AND (bind_ip IS NULL OR bind_ip = ?)'
        params += (ip,)
    return db.execute(query + ' ORDER BY published_port, protocol, bind_ip, hostname', params).fetchall()


def binding_label(ip):
    if ip is None:
        return 'All IPv4 interfaces'
    address = IPv4Address(ip)
    return f'{address} (loopback only)' if address.is_loopback else str(address)
