# Sentinel systemd packaging (Linux local profile)

This directory contains hardened systemd units for the Linux local profile:

- `sentinel-agent.service` — runs the journal collector (`journalctl` over OpenSSH `sshd`/`sshd-session` messages) as the unprivileged `sentinel` user.
- `sentinel-api.service` — serves the loopback-only HTTP API and embedded analyst explorer on `127.0.0.1:8787`.

Both services share the SQLite database `/var/lib/sentinel/sentinel.db` in WAL mode. The collector writes facts, raw events, bookmarks and incidents; the API reads them and appends analyst workflow changes (notes, status transitions, suppressions).

## Build and install

Run these steps as root (or prefix with `sudo`):

```bash
# 1. Build release binaries (from the repository root)
cargo build --release -p sentinel-agent -p sentinel-api

# 2. Install binaries
install -d /usr/local/bin
install -m 0755 target/release/sentinel-agent  /usr/local/bin/sentinel-agent
install -m 0755 target/release/sentinel-api    /usr/local/bin/sentinel-api
install -m 0755 target/release/sentinel-backup /usr/local/bin/sentinel-backup

# 3. Create the dedicated, non-login service account
useradd --system --no-create-home --home-dir /var/lib/sentinel \
  --shell /usr/sbin/nologin --user-group sentinel

# 4. Optional but useful for manual diagnostics: make the service account a
#    systemd-journal member (the unit also grants this via SupplementaryGroups=)
usermod -aG systemd-journal sentinel

# 5. Install the unit files
install -m 0644 packaging/systemd/sentinel-agent.service /etc/systemd/system/
install -m 0644 packaging/systemd/sentinel-api.service   /etc/systemd/system/

# 6. Reload and enable
systemctl daemon-reload
systemctl enable --now sentinel-agent.service
systemctl enable --now sentinel-api.service
```

`StateDirectory=sentinel` makes systemd create `/var/lib/sentinel` owned by `sentinel:sentinel` with mode `0700` on first start. The database, its `-wal`/`-shm` sidecars and the API token file all live there.

## Verify

```bash
systemctl status sentinel-agent.service sentinel-api.service

# Agent runtime logs (errors, stale bookmark notices)
journalctl -u sentinel-agent -f

# API runtime logs (startup, one-time explorer URL, request lines; never tokens after startup)
journalctl -u sentinel-api -f

# Check the collector can read the journal as the service user
sudo -u sentinel journalctl --no-pager -o json -n 1 --identifier=sshd --identifier=sshd-session

# Check the API is loopback-only and reachable
ss -ltnp | grep 8787
TOKEN=$(sudo cat /var/lib/sentinel/sentinel.db.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/health
```

The explorer URL is printed once at API startup with the token in the URL fragment (`http://127.0.0.1:8787/#token=...`). Since startup output goes to the journal, anyone who can read `journalctl -u sentinel-api` can see that line; it never prints the token on later request logs. Use the token file plus the fixed URL if you prefer.

## State, permissions and rotation

- Database: `/var/lib/sentinel/sentinel.db` (plus `sentinel.db-wal` and `sentinel.db-shm` while running), owner `sentinel:sentinel`, directory mode `0700`, files created under `UMask=0077`.
- API token: `/var/lib/sentinel/sentinel.db.token`, mode `0600`, owner `sentinel:sentinel`, created on first API start. Delete it while the API is stopped to force a new token on next start (all existing sessions must re-authenticate).
- Raw payload retention is managed by the application (30 days by default; facts 12 months). Nothing rotates the SQLite file externally; `journald` manages service logs.

### Backup

Stop both services for a simple, consistent file copy:

```bash
systemctl stop sentinel-api.service sentinel-agent.service
install -d -m 0700 /var/backups/sentinel
cp -a /var/lib/sentinel/sentinel.db* /var/backups/sentinel/
systemctl start sentinel-agent.service sentinel-api.service
```

To avoid stopping the services, use `sentinel-backup`. It takes a consistent snapshot through SQLite's online backup API while the collector and API keep the database open in WAL mode:

```bash
install -d -m 0700 -o sentinel -g sentinel /var/backups/sentinel
sudo -u sentinel sentinel-backup --database /var/lib/sentinel/sentinel.db \
  --output "/var/backups/sentinel/sentinel-$(date +%F).db"
```

The backup does not include `sentinel.db.token`. See [BACKUP_RESTORE.md](../../docs/BACKUP_RESTORE.md) for verification, restore and retention details.

Keep backups restricted (`0700` directory): they contain raw logon evidence and the token if you copied `sentinel.db.token`.

### Restore

```bash
systemctl stop sentinel-api.service sentinel-agent.service
install -o sentinel -g sentinel -m 0600 /var/backups/sentinel/sentinel-YYYY-MM-DD.db /var/lib/sentinel/sentinel.db
rm -f /var/lib/sentinel/sentinel.db-wal /var/lib/sentinel/sentinel.db-shm
systemctl start sentinel-agent.service sentinel-api.service
```

A restored database resumes from its saved journal cursor; if the journal has rotated past it, the collector records a `stale_bookmark` gap and starts at the current tail, as documented in [LINUX_COLLECTOR.md](../../docs/LINUX_COLLECTOR.md).

## Security notes

- **No root:** the agent never runs as root. Journal read access comes from `SupplementaryGroups=systemd-journal`; capabilities are dropped (`CapabilityBoundingSet=` and `AmbientCapabilities=` are empty).
- **Loopback only:** `sentinel-api` refuses non-loopback binds and has no TLS or per-analyst identity. Do not reverse-proxy, port-forward or firewall-expose `127.0.0.1:8787` without adding authentication and transport security. Analyst access is expected to be via local SSH port forwarding or on the host itself.
- **Token handling:** `<database>.token` is mode `0600`; only root and `sentinel` can read it. Do not commit, paste or copy it into shared logs. Startup logs contain the one-time token URL, so restrict journal read access accordingly.
- **Filesystem hardening:** both units use `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `UMask=0077` and an empty capability set. Only `/var/lib/sentinel` (via `StateDirectory=`) is writable. The agent keeps `AF_UNIX` for `journalctl`'s journald socket and read access to `/run/systemd/journal` and `/var/log/journal`; the API restricts sockets to `AF_UNIX AF_INET AF_INET6` for its loopback listener.
- **Shared database:** the two units are ordered (`After=sentinel-agent.service`) but not coupled with `Requires=`, so restarting one does not stop the other. Both open the same SQLite WAL database; do not point them at different generations or delete sidecar files while running.
