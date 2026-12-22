# Backup and restore · local profile

Sentinel stores the local spool in one SQLite database in WAL mode (`sentinel.db` by default). WAL lets the collector and loopback API read and write concurrently, but it means copying only `sentinel.db` while a process is running is not a valid backup: committed rows may still live in `sentinel.db-wal`, and a naive file copy can capture a half-written file. Backups must use a consistent SQLite snapshot instead.

## Taking a backup

Use the `sentinel-backup` CLI. It opens the existing database, copies a point-in-time snapshot through SQLite's online backup API, and prints a short summary:

```bash
sentinel-backup --database sentinel.db --output /backups/sentinel-2026-12-22.db
# backup=/backups/sentinel-2026-12-22.db facts=33 incidents=1 raw_bytes=41234
```

- `--database FILE` defaults to `sentinel.db` and must already exist; the tool refuses to create an empty database.
- `--output FILE` is required. Missing parent directories are created. The destination must not already exist and must not resolve to the open database file; both cases fail instead of overwriting an existing backup or the source.
- The snapshot uses `Store::backup_to` in `crates/agent-core` (rusqlite's `backup::Backup`). It is safe while the collector or API keeps the database open in WAL mode and uses SQLite's own locking to read a consistent committed state; uncommitted transactions are excluded.
- The backup is a single self-contained SQLite file. It does not include the `<database>.token` API token, and no `-wal` or `-shm` companion needs to be copied.

The tool exits non-zero with a message on stderr when the database is missing, the destination exists or is the source, or the copy fails. It is not a scheduler or rotation tool; invoke it from cron, a systemd timer or a Windows scheduled task according to the retention policy below.

## Verifying a backup

Check SQLite integrity and confirm the expected Sentinel data is present before relying on a snapshot:

```bash
sqlite3 /backups/sentinel-2026-12-22.db "PRAGMA integrity_check;"
```

The result should be `ok`. To verify at the application level, open the copy with `sentinel-api --database /backups/sentinel-2026-12-22.db` (on loopback) or a small test using `sentinel_agent_core::Store::open`, then confirm `health()` facts, raw bytes, generation and the incident/alert count match the source. The automated tests cover opening a snapshot through `Store::open` and reading facts, raw evidence, gaps and incidents after the original database is removed.

## Restoring a backup

1. Stop the collector and API processes that use the database (`sentinel-agent`, `sentinel-api`).
2. Keep the current database and its `-wal`/`-shm` files aside if you want to inspect them, or remove them. Do not leave stale `-wal` or `-shm` files next to the restored database; they belong to the old file and SQLite will not pair them safely with a restored one.
3. Copy the verified backup into place as the target database path (for example `sentinel.db`). Set ownership and tight permissions: `0700` on the directory and `0600` on the database file on Unix.
4. Keep or restore `<database>.token` separately if the API is used. The database backup does not contain the token. On the same host an existing token file continues to work; if the token is lost, or the backup is restored on a different host, delete the old token file and let `sentinel-api` generate a new one, then reissue the one-time explorer URL. Treat token files as secrets and rotate them after a restore drill or suspected exposure.
5. Start the services and check `/health`, incident counts and collector gaps before resuming collection.

`Store::open` may apply schema migrations to an older backup when it is opened; keep the pre-restore copy until the restored instance has been checked.

## Retention and off-host copies

- Backups contain event facts, account names, source IPs and compressed raw records, so protect them like the live database. SQLite's backup API does not encrypt or compress the output; apply host or storage-level encryption and access controls, and store copies outside the source tree and ideally off-host.
- Keep several dated snapshots (for example daily for a week and weekly for a month) according to local policy and the retention limits in [DATA_MODEL.md](DATA_MODEL.md). Avoid placing backups in a directory that is scanned as an input source.
- Periodically restore a backup into an isolated directory or host and run the verification steps above; an untested backup is not a recovery plan.

## Limitations

- No built-in encryption, compression, incremental/differential backups, scheduling, retention pruning or remote upload.
- The online backup is a point-in-time copy of committed SQLite state; it is not a continuous transaction log. Backups taken at long intervals can miss events admitted between snapshots, and uncheckpointed committed WAL frames are correctly included while uncommitted frames are not.
- Only the SQLite database is copied. The API bearer token (`<database>.token`), service configuration and host-level files are outside the snapshot.
- Restoring onto another host requires regenerating the API token and verifying that the collector bookmark/generation is appropriate for the new host; the local profile remains single-host and does not provide replication.
