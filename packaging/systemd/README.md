# Sentinel systemd packaging (Linux local profile)

This directory contains hardened systemd units for the Linux local profile:

- `sentinel-agent.service` — runs the journal collector (`journalctl` over OpenSSH `sshd`/`sshd-session` authentication and `sudo` command audit messages) as the unprivileged `sentinel` user.
- `sentinel-api.service` — serves the loopback-only HTTP API and embedded analyst explorer on `127.0.0.1:8787`.

The release tarball also contains the native Rune desktop console `sentinel-ui` (Linux alpha). It is a desktop app, not a service, so there is **no systemd unit for it**; `install.sh` installs the binary into `${PREFIX}/bin` when present in the source binaries directory.

Both services share the SQLite database `/var/lib/sentinel/sentinel.db` in WAL mode. The collector writes facts, raw events, bookmarks and incidents; the API reads them and appends analyst workflow changes (notes, status transitions, suppressions).

## Linux alpha quickstart

```bash
# 1. Build the five release service/CLI binaries and the native Rune desktop UI
cargo build --release --locked -p sentinel-agent --bins
cargo build --release --locked -p sentinel-api
CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --manifest-path apps/ui/Cargo.toml

# 2. Install binaries/units and enable + start both services as root
sudo ./packaging/systemd/install.sh --enable

# 3. Open the explorer URL printed once in the API journal (token is in the
#    URL fragment); use SSH port forwarding if the host is remote
journalctl -u sentinel-api -n 20 --no-pager

# 4. Check loopback health and the reported alpha version
TOKEN=$(sudo cat /var/lib/sentinel/sentinel.db.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/health

# 5. Take a consistent online backup while collection/API stay running
sudo install -d -m 0700 -o sentinel -g sentinel /var/backups/sentinel
sudo -u sentinel sentinel-backup --database /var/lib/sentinel/sentinel.db \
  --output "/var/backups/sentinel/sentinel-$(date +%F).db"
```

## Build and install

Build the release binaries (from the repository root), or extract the release
tarball which already contains `bin/` and `packaging/systemd/`:

```bash
cargo build --release --locked -p sentinel-agent --bins
cargo build --release --locked -p sentinel-api
```

Install as root with the installer:

```bash
# From a repo checkout (finds $CARGO_TARGET_DIR/release or target/release)
# or from an extracted tarball (finds its bin/ directory):
sudo ./packaging/systemd/install.sh --enable
```

What `packaging/systemd/install.sh` does:

- Copies the five Linux service/CLI binaries (`sentinel-agent`, `sentinel-api`,
  `sentinel-replay`, `sentinel-backup`, `sentinel-bench`) with mode `0755` into
  `${PREFIX}/bin` (default `/usr/local/bin`, or `--bin-dir DIR`), and also
  installs `sentinel-ui` with mode `0755` when it is present in the source
  binaries directory (the release tarball includes it). A partial build without
  `sentinel-ui` prints a warning and installs the five service binaries; it does
  not fail. No systemd unit is installed for the desktop UI.
- Creates the `sentinel` system group/user if missing (system account, home
  `/var/lib/sentinel`, nologin shell) and adds it to `systemd-journal` when that
  group exists. It never creates `/var/lib/sentinel` itself; systemd's
  `StateDirectory=sentinel` does that on first service start.
- Installs `sentinel-agent.service` and `sentinel-api.service` with mode `0644`
  into `/etc/systemd/system` (or `--unit-dir DIR`). For a custom
  `--bin-dir`/`--prefix`, the unit `ExecStart` paths are rewritten to match.
- Runs `systemctl daemon-reload` only when systemd is actually running. If
  `systemctl` is absent or systemd is not booted (containers), it installs the
  files, prints a warning and still exits successfully; `--no-systemd` skips
  units entirely.
- **Does not enable or start services by default.** Pass `--enable` to reload,
  enable both units and start them now, or `--start` to start them without
  enabling. `--no-systemd` and `--skip-user` are useful for containers and
  staging tests; `--help` prints all options.
- Never opens, creates, modifies or removes `/var/lib/sentinel`, `sentinel.db`
  or the API token file.

Staging test without root, systemd or service-account changes:

```bash
./packaging/systemd/install.sh \
  --prefix "$PWD/stage/prefix" --unit-dir "$PWD/stage/systemd" --skip-user
```

Manual equivalent (use if you prefer not to run the script):

```bash
install -d /usr/local/bin
for binary in sentinel-agent sentinel-api sentinel-replay sentinel-backup sentinel-bench sentinel-ui; do
  install -m 0755 "target/release/$binary" "/usr/local/bin/$binary"
done
useradd --system --no-create-home --home-dir /var/lib/sentinel \
  --shell /usr/sbin/nologin --user-group sentinel
usermod -aG systemd-journal sentinel
install -m 0644 packaging/systemd/sentinel-agent.service /etc/systemd/system/
install -m 0644 packaging/systemd/sentinel-api.service   /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now sentinel-agent.service sentinel-api.service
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
sudo -u sentinel journalctl --no-pager -o json -n 1 --identifier=sshd --identifier=sshd-session --identifier=sudo

# Check the API is loopback-only and reachable
ss -ltnp | grep 8787
TOKEN=$(sudo cat /var/lib/sentinel/sentinel.db.token)
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8787/api/v1/health
```

The explorer URL is printed once at API startup with the token in the URL fragment (`http://127.0.0.1:8787/#token=...`). Since startup output goes to the journal, anyone who can read `journalctl -u sentinel-api` can see that line; it never prints the token on later request logs. Use the token file plus the fixed URL if you prefer, including for the native console: `sentinel-ui --url http://127.0.0.1:8787 --token-file /var/lib/sentinel/sentinel.db.token` (needs read access to the `0600` token file, for example run it as the desktop user after copying the token to a user-only file, or use `--token`/the in-app connection screen; see [docs/RUNE_UI.md](../../docs/RUNE_UI.md)).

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
