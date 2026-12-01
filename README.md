# Doctrinopolis

Doctrinopolis is an internal IPv4 inventory. It runs on Flask with server-rendered HTML, CSS, and a single SQLite database.

## Install

Use Python 3.11 or newer with `venv` and `pip`. Browser-based restores require the SQLite version used by Python to be at least 3.37. Check it with `python3 -c 'import sqlite3; print(sqlite3.sqlite_version)'`. [SQLite documentation](https://www.sqlite.org/pragma.html#pragma_table_list)

From the root of your Doctrinopolis checkout, create a virtual environment and install the dependencies:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/flask --app app run --host 127.0.0.1 --port 5000
```

Open `http://127.0.0.1:5000`, create the first administrator, then sign in. The app creates `instance/inventory.sqlite3` on startup. To use a different database, set `DOCTRINOPOLIS_DB` to its absolute path before starting the app. Keep using the same database when moving from first-run setup to the production service.

For an always-on Linux installation, stop the local Flask server after setup and follow the [operations guide](docs/operations.md#run-as-a-linux-service) to configure Gunicorn, systemd, and Nginx Proxy Manager.

## Accounts

Administrators edit inventory and manage local users. The read-only role can browse and search the inventory. The admin audit log records inventory and user changes by actor and UTC timestamp.

Use **My account** to change your password. In **Users**, administrators can reset another user's password or disable and re-enable an account. Changing or resetting a password, or disabling an account, revokes all of that account's sessions. At least one administrator must stay enabled.

## Inventory

- Create a named subnet with a CIDR such as `192.168.10.0/24` or a dotted mask such as `192.168.10.0 255.255.255.0`. The app normalizes the input to the network boundary and rejects overlaps. Addresses are generated a page at a time, and only assignments are stored. Network and broadcast endpoints are reserved on ordinary subnets. Both endpoints of a `/31` are usable, and `/32` denotes a single address.
- Set an optional VLAN ID in Network properties. The ID appears in the subnet details and map inspector.
- Select an IP to assign it to a new or existing host. A host can own multiple IP assignments across subnets. Mark an assignment as a gateway, or designate one default gateway for the subnet.
- Choose **Assign as virtual IP** for a floating address such as a firewall failover IP. Give it a name and optionally mark it as the subnet’s default gateway. Virtual IPs are assigned inventory records with no host owner.
- In a virtual IP’s **Linked hosts** panel, add failover members that can take over the address and consumers that use it. Network topology draws these recorded relationships separately from actual IP assignments.
- Mark infrastructure hosts as hypervisors to make them available in the VM host selector on other hosts.
- Enable **Runs Docker** on a host, then use **Containers** to catalogue standalone containers or create a stack on that host. A container can record its image and Compose service, and it can keep its own tags, IPs, and ports. Selecting a stack supplies the Docker host when the host field is empty. A Docker host can itself be a VM.
- In **Container ports**, record internal TCP or UDP ports and optional host-port mappings. Published ports appear automatically on the Docker host and on matching host IPs. Leave the bind IP blank for all IPv4 interfaces, or record a specific host or loopback address. Update the container record to change the mapping.
- Select tags from **Existing tags** in Host properties, or enter comma-separated names under **New tags**. Each tag appears as a folder in the Hosts sidebar, and a host can appear in multiple folders.
- Open **Network map** to switch between subnet topology and the expandable hosting hierarchy. Containers are grouped into their stack under each Docker host. Select a host or subnet to inspect it, use the sidebar or tag picker to narrow the diagram, or use **Focus on this host** to see one host's attachments or hosting branch. The map reflects saved inventory and hosting relationships.
- Add DHCP ranges on the subnet page. An IP inside a pool can still have inventory assigned to it, for example to document a DHCP reservation.
- Record TCP and UDP ports or ranges on the IP details page. Port entries are entered manually.
- Use the toolbar search to open an IPv4 address, host, subnet, or virtual IP. Search by hostname, tag, network name, CIDR, virtual IP name, or VLAN ID such as `VLAN 20`.

## Operations

See the [operations guide](docs/operations.md) for service management, reverse proxy setup, backups, restore drills, upgrades, and troubleshooting.

## License

Doctrinopolis is released under the [MIT License](LICENSE).
