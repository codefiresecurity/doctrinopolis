PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1))
);
CREATE TABLE IF NOT EXISTS login_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    cidr TEXT NOT NULL UNIQUE,
    first_ip INTEGER NOT NULL,
    last_ip INTEGER NOT NULL,
    vlan_id INTEGER CHECK (vlan_id IS NULL OR (typeof(vlan_id) = 'integer' AND vlan_id BETWEEN 1 AND 4094))
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    hostname TEXT NOT NULL COLLATE NOCASE UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    hypervisor INTEGER NOT NULL DEFAULT 0 CHECK (hypervisor IN (0, 1)),
    vm_host_id INTEGER REFERENCES hosts(id) ON DELETE RESTRICT,
    docker_host INTEGER NOT NULL DEFAULT 0 CHECK (docker_host IN (0, 1)),
    docker_host_id INTEGER REFERENCES hosts(id) ON DELETE RESTRICT CHECK (docker_host_id IS NULL OR vm_host_id IS NULL)
);
CREATE TABLE IF NOT EXISTS docker_stacks (
    id INTEGER PRIMARY KEY,
    docker_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE RESTRICT,
    name TEXT NOT NULL COLLATE NOCASE CHECK (length(trim(name)) BETWEEN 1 AND 80),
    description TEXT NOT NULL DEFAULT '',
    UNIQUE (docker_host_id, name)
);
CREATE TABLE IF NOT EXISTS container_details (
    host_id INTEGER PRIMARY KEY REFERENCES hosts(id) ON DELETE CASCADE,
    stack_id INTEGER REFERENCES docker_stacks(id) ON DELETE RESTRICT,
    image TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS container_details_stack ON container_details (stack_id);
CREATE TABLE IF NOT EXISTS container_ports (
    id INTEGER PRIMARY KEY,
    container_id INTEGER NOT NULL REFERENCES container_details(host_id) ON DELETE CASCADE,
    protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP')),
    container_port INTEGER NOT NULL CHECK (container_port BETWEEN 1 AND 65535),
    published_port INTEGER CHECK (published_port BETWEEN 1 AND 65535),
    bind_ip INTEGER CHECK (bind_ip BETWEEN 1 AND 4294967295),
    description TEXT NOT NULL DEFAULT '',
    CHECK (published_port IS NOT NULL OR bind_ip IS NULL)
);
CREATE UNIQUE INDEX IF NOT EXISTS container_port_mapping ON container_ports
    (container_id, protocol, container_port, COALESCE(published_port, 0), COALESCE(bind_ip, 0));
CREATE INDEX IF NOT EXISTS container_ports_published ON container_ports (published_port, protocol);
CREATE TABLE IF NOT EXISTS tags (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    name_key TEXT NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS host_tags (
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    tag_id INTEGER NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    PRIMARY KEY (host_id, tag_id)
);
CREATE TABLE IF NOT EXISTS addresses (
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
);
CREATE INDEX IF NOT EXISTS addresses_host ON addresses (host_id);
CREATE INDEX IF NOT EXISTS hosts_vm_host ON hosts (vm_host_id);
CREATE UNIQUE INDEX IF NOT EXISTS network_default_gateway ON addresses (network_id)
    WHERE default_gateway = 1;
CREATE TABLE IF NOT EXISTS virtual_ip_hosts (
    network_id INTEGER NOT NULL,
    ip INTEGER NOT NULL,
    host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('failover', 'consumer')),
    PRIMARY KEY (network_id, ip, host_id, role),
    FOREIGN KEY (network_id, ip) REFERENCES addresses(network_id, ip) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS virtual_ip_hosts_host ON virtual_ip_hosts (host_id);
CREATE TABLE IF NOT EXISTS dhcp_pools (
    id INTEGER PRIMARY KEY,
    network_id INTEGER NOT NULL REFERENCES networks(id) ON DELETE CASCADE,
    first_ip INTEGER NOT NULL,
    last_ip INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    CHECK (first_ip <= last_ip)
);
CREATE INDEX IF NOT EXISTS dhcp_pools_network ON dhcp_pools (network_id, first_ip);
CREATE TABLE IF NOT EXISTS ports (
    id INTEGER PRIMARY KEY,
    network_id INTEGER NOT NULL,
    ip INTEGER NOT NULL,
    port_start INTEGER NOT NULL CHECK (port_start BETWEEN 1 AND 65535),
    port_end INTEGER NOT NULL CHECK (port_end BETWEEN port_start AND 65535),
    protocol TEXT NOT NULL CHECK (protocol IN ('TCP', 'UDP')),
    status TEXT NOT NULL CHECK (status IN ('Open', 'Closed', 'Unknown')),
    description TEXT NOT NULL DEFAULT '',
    UNIQUE (network_id, ip, protocol, port_start, port_end),
    FOREIGN KEY (network_id, ip) REFERENCES addresses(network_id, ip) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    recorded_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL
);
