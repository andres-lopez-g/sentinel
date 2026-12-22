#!/usr/bin/env bash
# End-to-end Linux alpha smoke check for Sentinel.
#
# Default mode exercises the release binaries against synthetic data and a
# fake journalctl, so it runs without systemd or a real journal. Pass
# --live-journal to additionally verify the real journalctl/logger path.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${SENTINEL_BIN_DIR:-$ROOT_DIR/target/release}"
case "$BIN_DIR" in
  /*) ;;
  *) BIN_DIR="$ROOT_DIR/$BIN_DIR" ;;
esac

usage() {
  cat <<'EOF'
usage: scripts/linux-alpha-smoke.sh

Runs the Linux alpha smoke suite using binaries from SENTINEL_BIN_DIR
(default: target/release relative to the repository root).

Uses synthetic data and a fake journalctl. It is deterministic and does not
need systemd, root or journal read access.
EOF
}

for argument in "$@"; do
  case "$argument" in
    --help | -h)
      usage
      exit 0
      ;;
    *)
      echo "unknown argument: $argument" >&2
      usage >&2
      exit 2
      ;;
  esac
done

fail() {
  echo "SMOKE FAILED: $*" >&2
  exit 1
}

ok() {
  echo "[ok] $*"
}

step() {
  echo "==> $*"
}

check_python() {
  local description="$1"
  shift
  if ! python3 - "$@"; then
    fail "$description"
  fi
  ok "$description"
}

for tool in python3 curl; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    fail "required tool '$tool' was not found in PATH"
  fi
done

missing=()
for binary in sentinel-replay sentinel-agent sentinel-api sentinel-backup sentinel-bench; do
  if [[ ! -x "$BIN_DIR/$binary" ]]; then
    missing+=("$binary")
  fi
done
if ((${#missing[@]} > 0)); then
  echo "ERROR: missing release binaries in $BIN_DIR: ${missing[*]}" >&2
  echo "Build them and point SENTINEL_BIN_DIR at the target release directory:" >&2
  echo "  CARGO_TARGET_DIR=/path/to/target cargo build --release -p sentinel-agent --bins -p sentinel-api" >&2
  echo "  SENTINEL_BIN_DIR=/path/to/target/release $0" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-alpha-smoke.XXXXXX")"
API_PID=""
API_TOKEN=""
API_BASE=""

cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$API_PID" ]]; then
    kill -TERM "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
  if [[ -n "${TMP_DIR:-}" && -d "$TMP_DIR" ]]; then
    rm -rf -- "$TMP_DIR"
  fi
  exit "$status"
}
trap cleanup EXIT

pick_port() {
  python3 - <<'PY'
import socket

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
}

http_get() {
  local path="$1" body="$2" headers="$3" auth="${4:-yes}"
  local -a curl_args=(-sS --max-time 10 -D "$headers" -o "$body" -w '%{http_code}')
  if [[ "$auth" == "yes" ]]; then
    curl_args+=(-H "Authorization: Bearer $API_TOKEN")
  fi
  curl "${curl_args[@]}" "$API_BASE$path"
}

fetch_http() {
  local description="$1" path="$2" body="$3" headers="$4" auth="${5:-yes}"
  local status
  status="$(http_get "$path" "$body" "$headers" "$auth")" || fail "$description (curl failed)"
  if [[ "$status" != "200" ]]; then
    fail "$description (HTTP $status)"
  fi
}

start_api() {
  local database="$1" token_file="$2" port="$3" log_file="$4"
  API_BASE="http://127.0.0.1:$port"
  API_TOKEN=""
  "$BIN_DIR/sentinel-api" \
    --database "$database" \
    --bind "127.0.0.1:$port" \
    --token-file "$token_file" >"$log_file" 2>&1 &
  API_PID=$!

  local attempt status
  for ((attempt = 0; attempt < 100; attempt++)); do
    if ! kill -0 "$API_PID" 2>/dev/null; then
      echo "sentinel-api exited before becoming ready:" >&2
      cat "$log_file" >&2
      return 1
    fi
    if [[ -s "$token_file" ]]; then
      API_TOKEN="$(tr -d '\r\n' <"$token_file")"
      status="$(http_get /api/v1/health "$TMP_DIR/ready.json" "$TMP_DIR/ready.headers" 2>/dev/null)" || status=""
      if [[ "$status" == "200" ]]; then
        return 0
      fi
    fi
    sleep 0.1
  done
  echo "sentinel-api did not become ready within 10 seconds:" >&2
  cat "$log_file" >&2
  return 1
}

stop_api() {
  if [[ -n "$API_PID" ]]; then
    kill -TERM "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
    API_PID=""
  fi
}

# ---------------------------------------------------------------------------
# 1. Synthetic Linux demo replay
# ---------------------------------------------------------------------------
step "Replaying synthetic OpenSSH demo"
REPLAY_OUT="$("$BIN_DIR/sentinel-replay" --linux-demo --database "$TMP_DIR/demo.db" --generation smoke-linux)" ||
  fail "sentinel-replay --linux-demo failed"
echo "$REPLAY_OUT"
for expected in "admitted=21" "facts=21" "failed=0" "alerts=1" "incidents=1"; do
  if ! grep -q -- "$expected" <<<"$REPLAY_OUT"; then
    fail "replay output is missing '$expected'"
  fi
done
ok "linux demo replay: admitted=21 facts=21 alerts=1 incidents=1"

# ---------------------------------------------------------------------------
# 2. Loopback API and explorer against the demo database
# ---------------------------------------------------------------------------
step "Starting loopback API against demo database"
PORT="${PORT:-}"
if [[ -z "$PORT" ]]; then
  PORT="$(pick_port)" || fail "could not pick a free loopback port"
fi
start_api "$TMP_DIR/demo.db" "$TMP_DIR/demo.token" "$PORT" "$TMP_DIR/demo-api.log" ||
  fail "sentinel-api failed to start on 127.0.0.1:$PORT"
ok "API ready at http://127.0.0.1:$PORT"

token_mode="$(stat -c '%a' "$TMP_DIR/demo.token" 2>/dev/null || true)"
if [[ "$token_mode" != "600" ]]; then
  fail "API token file mode is '$token_mode', expected 600"
fi
ok "API token file mode 0600"

status="$(http_get /api/v1/health "$TMP_DIR/unauth.json" "$TMP_DIR/unauth.headers" no)" ||
  fail "unauthenticated health request failed to run"
if [[ "$status" != "401" ]]; then
  fail "unauthenticated /api/v1/health returned HTTP $status, expected 401"
fi
ok "unauthenticated API request rejected with 401"

fetch_http "GET /api/v1/health" /api/v1/health "$TMP_DIR/health.json" "$TMP_DIR/health.headers"
check_python "health reports source=linux.journal and fact_count=21" "$TMP_DIR/health.json" <<'PY'
import json
import sys

health = json.load(open(sys.argv[1], encoding="utf-8"))
assert health["source"] == "linux.journal", health
assert health["generation"] == "smoke-linux", health
assert health["fact_count"] == 21, health
assert health["open_gaps"] == 0, health
assert health["degraded_reason"] is None, health
PY

fetch_http "GET /api/v1/events?code=1002&account=j.doe" \
  "/api/v1/events?code=1002&account=j.doe" \
  "$TMP_DIR/events-fail.json" "$TMP_DIR/events-fail.headers"
check_python "events filter code=1002 account=j.doe returns 5 failures" "$TMP_DIR/events-fail.json" <<'PY'
import json
import sys

items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
assert len(items) == 5, items
for item in items:
    assert item["code"] == "1002", item
    assert str(item.get("account") or "").lower() == "j.doe", item
    assert item["source_ip"] == "203.0.113.45", item
    assert item["host"] == "edge-01", item
PY

fetch_http "GET /api/v1/events?code=1001&account=j.doe" \
  "/api/v1/events?code=1001&account=j.doe" \
  "$TMP_DIR/events-ok.json" "$TMP_DIR/events-ok.headers"
check_python "events filter code=1001 account=j.doe returns 1 success" "$TMP_DIR/events-ok.json" <<'PY'
import json
import sys

items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
assert len(items) == 1, items
item = items[0]
assert item["code"] == "1001", item
assert item["outcome"] == "success", item
assert str(item.get("account") or "").lower() == "j.doe", item
assert item["source_ip"] == "203.0.113.45", item
assert item["host"] == "edge-01", item
PY

fetch_http "GET /api/v1/incidents" /api/v1/incidents "$TMP_DIR/incidents.json" "$TMP_DIR/incidents.headers"
check_python "incidents list has one critical incident for edge-01/j.doe" "$TMP_DIR/incidents.json" <<'PY'
import json
import sys

items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
assert len(items) == 1, items
incident = items[0]
assert incident["host"] == "edge-01", incident
assert str(incident.get("account") or "").lower() == "j.doe", incident
assert incident["status"] == "open", incident
assert incident["severity"] == "critical", incident
assert incident["risk_score"] == 85, incident
assert incident["alert_count"] == 1, incident
PY

INCIDENT_ID="$(python3 - "$TMP_DIR/incidents.json" <<'PY'
import json
import sys

print(json.load(open(sys.argv[1], encoding="utf-8"))["items"][0]["id"])
PY
)"
fetch_http "GET /api/v1/incidents/$INCIDENT_ID" "/api/v1/incidents/$INCIDENT_ID" \
  "$TMP_DIR/incident-detail.json" "$TMP_DIR/incident-detail.headers"
check_python "incident detail has one alert with 6 evidence links and roles" \
  "$TMP_DIR/incident-detail.json" "$INCIDENT_ID" <<'PY'
import json
import sys

detail = json.load(open(sys.argv[1], encoding="utf-8"))
assert str(detail["incident"]["id"]) == sys.argv[2], detail["incident"]
alerts = detail["alerts"]
assert len(alerts) == 1, alerts
alert = alerts[0]
assert alert["rule_id"] == "auth_failure_burst_then_success", alert
evidence = alert["evidence"]
assert len(evidence) == 6, evidence
roles = [item["role"] for item in evidence]
assert roles.count("trigger") == 1, roles
assert roles.count("failure") == 5, roles
PY

fetch_http "GET /" / "$TMP_DIR/index.html" "$TMP_DIR/index.headers" no
check_python "GET / serves explorer HTML with security headers" \
  "$TMP_DIR/index.html" "$TMP_DIR/index.headers" <<'PY'
import sys

body = open(sys.argv[1], encoding="utf-8").read()
raw_headers = open(sys.argv[2], encoding="utf-8").read()
headers = {}
for line in raw_headers.splitlines():
    if ":" in line:
        name, value = line.split(":", 1)
        headers.setdefault(name.strip().lower(), value.strip())

assert "Sentinel" in body, body[:200]
assert headers.get("content-type", "").startswith("text/html"), headers
assert headers.get("x-content-type-options") == "nosniff", headers
assert headers.get("x-frame-options") == "DENY", headers
assert headers.get("referrer-policy") == "no-referrer", headers
assert "default-src 'self'" in headers.get("content-security-policy", ""), headers
assert "x-request-id" in headers, headers
PY

# ---------------------------------------------------------------------------
# 3. Online backup, local benchmark and fake-journal agent
# ---------------------------------------------------------------------------
step "Taking consistent online backup while API is running"
BACKUP_OUT="$("$BIN_DIR/sentinel-backup" --database "$TMP_DIR/demo.db" --output "$TMP_DIR/backup.db")" ||
  fail "sentinel-backup failed"
echo "$BACKUP_OUT"
if ! grep -q 'backup=' <<<"$BACKUP_OUT"; then
  fail "backup output is missing 'backup='"
fi
if ! grep -q 'facts=21' <<<"$BACKUP_OUT"; then
  fail "backup output is missing 'facts=21'"
fi
if [[ ! -s "$TMP_DIR/backup.db" ]]; then
  fail "backup file was not created: $TMP_DIR/backup.db"
fi
check_python "backup snapshot passes integrity check and holds 21 facts" "$TMP_DIR/backup.db" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
try:
    assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert connection.execute("SELECT COUNT(*) FROM fact").fetchone()[0] == 21
    assert connection.execute("SELECT COUNT(*) FROM alert").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM incident").fetchone()[0] == 1
finally:
    connection.close()
PY

stop_api
ok "demo API stopped"

step "Running local spool benchmark"
BENCH_JSON="$("$BIN_DIR/sentinel-bench" --database "$TMP_DIR/bench.db" --events 200 --query-iterations 10 --json)" ||
  fail "sentinel-bench failed"
echo "$BENCH_JSON"
printf '%s\n' "$BENCH_JSON" >"$TMP_DIR/bench.json"
check_python "benchmark JSON reports 200 facts and no alerts" "$TMP_DIR/bench.json" <<'PY'
import json
import sys

result = json.load(open(sys.argv[1], encoding="utf-8"))
assert result["events"] == 200, result
assert result["fact_count"] == 200, result
assert result["query_iterations"] == 10, result
assert result["alerts"] == 0, result
assert result["incidents"] == 0, result
assert result["open_gaps"] == 0, result
assert result["db_bytes"] > 0, result
PY

step "Running sentinel-agent --once with fake journalctl"
FAKE_DIR="$TMP_DIR/fake-journal"
mkdir -p "$FAKE_DIR"
python3 - "$FAKE_DIR" <<'PY'
import json
import sys
import time
from pathlib import Path

out = Path(sys.argv[1])
now_us = time.time_ns() // 1000


def entry(cursor, micros, identifier, message):
    return json.dumps(
        {
            "__CURSOR": cursor,
            "__REALTIME_TIMESTAMP": str(micros),
            "_HOSTNAME": "edge-01",
            "SYSLOG_IDENTIFIER": identifier,
            "MESSAGE": message,
            "_BOOT_ID": "smoke-boot",
            "__SEQNUM": cursor,
            "_PID": "4242",
        },
        separators=(",", ":"),
    )


base = now_us - 6 * 60 * 1_000_000
batch = []
for index in range(5):
    identifier = "sshd" if index % 2 == 0 else "sshd-session"
    batch.append(
        entry(
            f"c{index + 1}",
            base + index * 30_000_000,
            identifier,
            f"Failed password for j.doe from 203.0.113.45 port {40001 + index} ssh2",
        )
    )
batch.append(
    entry(
        "c6",
        base + 180_000_000,
        "sshd-session",
        "Accepted password for j.doe from 203.0.113.45 port 40006 ssh2",
    )
)
(out / "batch.ndjson").write_text("\n".join(batch) + "\n", encoding="utf-8")
(out / "tail.ndjson").write_text(
    entry(
        "tail-cursor",
        now_us - 7 * 60 * 1_000_000,
        "sshd",
        "Accepted publickey for bootstrap from 192.0.2.1 port 22 ssh2",
    )
    + "\n",
    encoding="utf-8",
)
(out / "health_newest.ndjson").write_text(
    entry(
        "health-newest",
        now_us - 2 * 60 * 1_000_000,
        "systemd",
        "Started Journal Service",
    )
    + "\n",
    encoding="utf-8",
)
(out / "health_old.ndjson").write_text(
    entry(
        "health-old",
        now_us - 48 * 3600 * 1_000_000,
        "systemd",
        "Boot old entry",
    )
    + "\n",
    encoding="utf-8",
)
PY

cat >"$FAKE_DIR/fake-journalctl.sh" <<'SH'
#!/bin/sh
dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
printf '%s\n' "$*" >>"$dir/journalctl-args.log"
has_id=0
lines0=0
lines1=0
lines200=0
until=0
after=""
for arg in "$@"; do
  case "$arg" in
    --identifier=*) has_id=1 ;;
    --lines=0) lines0=1 ;;
    --lines=1) lines1=1 ;;
    --lines=200) lines200=1 ;;
    --until=*) until=1 ;;
    --after-cursor=*) after="${arg#--after-cursor=}" ;;
  esac
done
if [ "$until" = 1 ]; then
  if [ "$has_id" = 1 ]; then
    echo "health query must not filter identifiers" >&2
    exit 1
  fi
  cat "$dir/health_old.ndjson"
  exit 0
fi
if [ "$lines1" = 1 ] && [ "$has_id" = 0 ]; then
  cat "$dir/health_newest.ndjson"
  exit 0
fi
if [ "$lines0" = 1 ]; then
  exit 0
fi
if [ "$lines1" = 1 ]; then
  cat "$dir/tail.ndjson"
  exit 0
fi
if [ "$lines200" = 1 ]; then
  if [ "$after" = "c6" ]; then
    exit 0
  fi
  cat "$dir/batch.ndjson"
  exit 0
fi
exit 0
SH
chmod 0755 "$FAKE_DIR/fake-journalctl.sh"

if ! "$BIN_DIR/sentinel-agent" --database "$TMP_DIR/agent.db" --once \
  --journalctl "$FAKE_DIR/fake-journalctl.sh" \
  >"$TMP_DIR/agent.stdout" 2>"$TMP_DIR/agent.stderr"; then
  echo "--- sentinel-agent stdout ---" >&2
  cat "$TMP_DIR/agent.stdout" >&2
  echo "--- sentinel-agent stderr ---" >&2
  cat "$TMP_DIR/agent.stderr" >&2
  fail "sentinel-agent --once failed with fake journalctl"
fi
check_python "fake-journal agent admitted 6 SSH facts and one incident" \
  "$TMP_DIR/agent.db" "$FAKE_DIR/journalctl-args.log" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
try:
    total = connection.execute("SELECT COUNT(*) FROM fact").fetchone()[0]
    assert total == 6, total
    codes = dict(
        connection.execute("SELECT code, COUNT(*) FROM fact GROUP BY code").fetchall()
    )
    assert codes == {"1001": 1, "1002": 5}, codes
    assert connection.execute("SELECT COUNT(*) FROM alert").fetchone()[0] == 1
    assert connection.execute("SELECT COUNT(*) FROM incident").fetchone()[0] == 1
    open_gaps = connection.execute(
        "SELECT COUNT(*) FROM gap WHERE recovered_at IS NULL"
    ).fetchone()[0]
    assert open_gaps == 0, open_gaps
    state = connection.execute(
        "SELECT source, generation, bookmark_xml FROM source_state"
    ).fetchone()
    assert state == ("linux.journal", "local-1", "c6"), state
finally:
    connection.close()

log = open(sys.argv[2], encoding="utf-8").read().splitlines()
assert any("--lines=200" in line for line in log), log
health_queries = [line for line in log if "--until=" in line]
assert health_queries, log
assert all("--identifier=" not in line for line in health_queries), health_queries
PY

echo "SMOKE OK"
