# Doctrinopolis

Doctrinopolis is an internal IPv4 inventory. It runs on Flask with server-rendered HTML, CSS, and a single SQLite database.

## Run locally

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
flask --app app run
```

Open `http://127.0.0.1:5000`. On the first visit, create an administrator and then sign in. Administrators edit inventory and manage local users. The read-only role can browse and search the inventory. The admin audit log records inventory and user changes by actor and UTC timestamp.

Use **My account** to change your password. In **Users**, administrators can reset another user's password or disable and re-enable an account. Changing or resetting a password, or disabling an account, revokes all of that account's sessions. At least one administrator must stay enabled.

## Inventory

- Create a named subnet with a CIDR such as `192.168.10.0/24` or a dotted mask such as `192.168.10.0 255.255.255.0`. The app normalizes the input to the network boundary and rejects overlaps. Addresses are generated a page at a time, and only assignments are stored. Network and broadcast endpoints are reserved on ordinary subnets. Both endpoints of a `/31` are usable, and `/32` denotes a single address.
- Select an IP to assign it to a new or existing host. A host can own multiple IP assignments across subnets. Mark an assignment as a gateway, or designate one default gateway for the subnet.
- Choose **Assign as virtual IP** for a floating address such as a firewall failover IP. Give it a name and optionally mark it as the subnet’s default gateway. Virtual IPs are assigned inventory records with no host owner.
- In a virtual IP’s **Linked hosts** panel, add failover members that can take over the address and consumers that use it. Network topology draws these recorded relationships separately from actual IP assignments.
- Mark infrastructure hosts as hypervisors to make them available in the VM host selector on other hosts.
- Enable **Runs Docker** on a host that runs containers. On each container's host record, select its **Docker host**. A Docker host can itself be a VM with a **VM host** selected.
- Select tags from **Existing tags** in Host properties, or enter comma-separated names under **New tags**. Each tag appears as a folder in the Hosts sidebar, and a host can appear in multiple folders.
- Open **Network map** to switch between subnet topology and the expandable hosting hierarchy. Select a host or subnet to inspect it, use the sidebar or tag picker to narrow the diagram, or use **Focus on this host** to see one host's attachments or hosting branch. The map reflects saved inventory and hosting relationships.
- Add DHCP ranges on the subnet page. An IP inside a pool can still have inventory assigned to it, for example to document a DHCP reservation.
- Record TCP and UDP ports or ranges on the IP details page. Port entries are entered manually.
- Use the toolbar search to open an IPv4 address, host, subnet, or virtual IP. Search by hostname, tag, network name, CIDR, virtual IP name, or VLAN ID such as `VLAN 20`.

## Internal Linux deployment

Complete initial setup over loopback before exposing the application through a reverse proxy. Run `app:create_app()` with your WSGI server bound to loopback behind an HTTPS reverse proxy. For example, after installing Gunicorn in the virtual environment:

```sh
DOCTRINOPOLIS_HTTPS=1 gunicorn --bind 127.0.0.1:8000 'app:create_app()'
```

Set `DOCTRINOPOLIS_HTTPS=1` when clients use HTTPS so the session cookie is sent only over HTTPS. The default database is `instance/inventory.sqlite3`. Set `DOCTRINOPOLIS_DB` to an absolute path to use a different file. Keep it on a writable local volume and outside the web root.

## Backup and restore

Administrators can open **Backup & Restore** in the web toolbar to download a verified SQLite backup or upload one from the current inventory schema, up to 64 MiB. Set any reverse-proxy upload limit to accommodate the file and its multipart headers. Keep downloaded backups private because they contain inventory and password hashes.

A web restore requires the administrator's current password and confirmation. It replaces the live inventory, users, and audit history in a single transaction. Everyone is signed out and must use an account from the backup. The app first saves the previous database in a `recovery/` directory next to the configured database. That copy remains available on the server for rollback. The restore process leaves the installation's session-signing secret in place and clears all stored sessions.

### Command-line backup and recovery

Use the SQLite backup command below while the app is running. Use the actual path configured in `DOCTRINOPOLIS_DB` if it differs from the default. The destination directory must already exist and should be private because backups contain credential hashes and inventory. Choose a new filename for each backup.

```sh
python backup.py backup instance/inventory.sqlite3 /path/to/backups/inventory-YYYY-MM-DD.sqlite3
```

Restore into a new file and start a separate loopback instance to rehearse recovery. Both commands verify the copy and refuse to overwrite an existing file. Restores keep accounts and passwords as of the backup and clear saved login sessions.

```sh
python backup.py restore /path/to/backups/inventory-YYYY-MM-DD.sqlite3 /path/to/recovery/inventory.sqlite3
DOCTRINOPOLIS_DB=/path/to/recovery/inventory.sqlite3 flask --app app run --port 5001
```

Sign in on `http://127.0.0.1:5001` with an administrator account from the backup. Check users, a subnet with assigned IPs, a host's ports, and a virtual IP's linked hosts. For production recovery, stop the service, update `DOCTRINOPOLIS_DB` to point to the verified recovered file, then restart. Keep the original database for rollback.
