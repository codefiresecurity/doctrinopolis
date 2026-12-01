# Doctrinopolis operations guide

Use this guide to run Doctrinopolis as a Linux service, put it behind Nginx Proxy Manager, and recover its SQLite data. Complete the [installation and first-admin setup](../README.md#install) before exposing the service through the proxy.

## Run as a Linux service

The example uses `/srv/doctrinopolis` as the checkout and `doctrinopolis` as an existing, unprivileged service account. Substitute your actual checkout path and account. The service account needs to read the checkout and write to the directory containing the database. Use a local filesystem for the SQLite database, its journal files, and the app’s recovery copies.

From the checkout, install Gunicorn into the virtual environment used for setup. [Gunicorn settings](https://gunicorn.org/reference/settings/)

```sh
.venv/bin/python -m pip install -r requirements.txt gunicorn
```

Create `/etc/systemd/system/doctrinopolis.service` with `sudoedit`. Set `DOCTRINOPOLIS_DB` to the database you initialized during first-run setup. `DOCTRINOPOLIS_HTTPS=1` sets secure session cookies for browsers using the HTTPS proxy.

```ini
[Unit]
Description=Doctrinopolis IP address management
After=network.target

[Service]
User=doctrinopolis
WorkingDirectory=/srv/doctrinopolis
Environment=DOCTRINOPOLIS_DB=/srv/doctrinopolis/instance/inventory.sqlite3
Environment=DOCTRINOPOLIS_HTTPS=1
ExecStart=/srv/doctrinopolis/.venv/bin/gunicorn --bind 0.0.0.0:8000 --workers 2 --timeout 300 app:create_app()
Restart=on-failure
UMask=0077

[Install]
WantedBy=multi-user.target
```

Allow inbound TCP `8000` from the proxy’s source IP in the app host’s firewall. On a host with a local reverse proxy, you can bind Gunicorn to `127.0.0.1:8000` instead. Stop any development server still using the same port, then enable the service.

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now doctrinopolis
sudo systemctl status doctrinopolis --no-pager
```

## Configure Nginx Proxy Manager

Create a proxy host for a dedicated app hostname and point that hostname’s DNS record at the proxy. Use `http` as the upstream scheme, the **Doctrinopolis server’s LAN IP** as the forward hostname, and `8000` as the forward port. Select a TLS certificate for the app hostname and enable **Force SSL**. Sign in from the HTTPS hostname. [Nginx Proxy Manager guide](https://nginxproxymanager.com/guide/)

In the proxy host’s **Advanced** settings, allow room for the app’s 64 MiB restore upload plus multipart headers. Allow extra response time for validation and restore. [NGINX upload size](https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size) · [NGINX proxy timeout](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_read_timeout)

```nginx
client_max_body_size 65m;
proxy_read_timeout 300s;
```

From the proxy server, check `curl -I http://APP_LAN_IP:8000/`, replacing `APP_LAN_IP` with the app server’s address. An initialized instance should redirect an unauthenticated request to `/login`.

## Manage the service

```sh
sudo systemctl status doctrinopolis --no-pager
sudo journalctl -u doctrinopolis -n 100 --no-pager
sudo journalctl -u doctrinopolis -f
sudo systemctl restart doctrinopolis
```

Run `sudo systemctl daemon-reload` before restarting when you change the unit file. If you change the database path, make sure it points to the intended file and the service account can write to its directory. An unexpected first-run setup screen often means the app opened a different database.

Take a verified backup before an upgrade. For an upgrade that requires a reliable rollback point, stop the service before taking that backup so no writes are missed. Update the checkout to the intended release, reinstall `requirements.txt` into the same virtual environment, and start the service. Doctrinopolis applies its schema upgrades at startup. Verify sign-in, a known subnet, and the Network map. If you must roll back a schema change, use the previous app version and a copy of the pre-upgrade database.

## Back up and restore

### Browser backup and restore

Administrators can use **Backup & Restore** in the toolbar to download a verified SQLite snapshot. Keep copies in private storage outside the app host. Backups contain network inventory and password hashes.

Browser restore accepts backups with the current inventory schema and compatible older backups, including those from before the Containers inventory or port mappings were added, up to 64 MiB. It requires the current administrator password and explicit confirmation. The restore replaces the live inventory, accounts, and audit history in one transaction. Existing sessions are revoked. Sign back in with an account from the backup.

Before applying a browser restore, the app saves a `doctrinopolis-before-restore-*.sqlite3` copy in `recovery/` next to the configured database. Keep that file until you have verified the restored instance.

### Command line backup and recovery

Run these commands from the application checkout. Substitute your configured database path and existing private destination directories. Choose a new destination file for each backup or restore. Both commands verify the copy and will refuse to overwrite an existing file.

```sh
.venv/bin/python backup.py backup /srv/doctrinopolis/instance/inventory.sqlite3 /path/to/backups/inventory-YYYY-MM-DD.sqlite3
.venv/bin/python backup.py restore /path/to/backups/inventory-YYYY-MM-DD.sqlite3 /path/to/recovery/inventory.sqlite3
```

You can take the backup while the app is running. The restore command copies the database into a separate file and clears stored sessions. Use the command line for uploads over the web limit or when the web interface is unavailable.

### Verify a recovered database

Start a separate loopback instance against the recovered file. Run it as a user that can write to that file and its directory.

```sh
DOCTRINOPOLIS_DB=/path/to/recovery/inventory.sqlite3 DOCTRINOPOLIS_HTTPS=0 \
  .venv/bin/flask --app app run --host 127.0.0.1 --port 5001
```

At `http://127.0.0.1:5001`, sign in with an administrator account from the backup. Verify a known user, a subnet and its assignments, a host’s ports, and a virtual IP’s linked hosts. To switch production to the verified file, stop the test instance and the systemd service, make the recovered database writable by the service account, and update the unit’s `DOCTRINOPOLIS_DB`. Run `sudo systemctl daemon-reload` and `sudo systemctl start doctrinopolis`, then check the HTTPS hostname. Keep the original database for rollback.

## Troubleshooting

- **Service fails to start** — Check `journalctl` for a port already in use, a missing Gunicorn executable, or a database path the service account cannot write to.
- **Proxy returns 502** — Test the app IP and port from the proxy host. Verify that Gunicorn is running, that it listens on an address the proxy can reach, and that the firewall allows the proxy’s connection.
- **Login returns to the sign-in page** — Use the HTTPS hostname when `DOCTRINOPOLIS_HTTPS=1` is enabled. A direct HTTP URL is suitable for a connectivity check.
- **Restore returns 413 or 504** — Check the per-host proxy upload size or timeout. For a timeout, inspect the service logs and verify the current inventory before retrying. Use the command-line restore procedure for backups over 64 MiB.
- **Backup or restore reports a write error** — Check free space and service-account permissions on the database directory and its `recovery/` subdirectory.
