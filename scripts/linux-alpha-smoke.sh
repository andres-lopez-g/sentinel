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

LIVE_JOURNAL=0
usage() {
  cat <<'EOF'
usage: scripts/linux-alpha-smoke.sh [--live-journal]

Runs the Linux alpha smoke suite using binaries from SENTINEL_BIN_DIR
(default: target/release relative to the repository root).

Default mode uses synthetic data and a fake journalctl. It is deterministic
and does not need systemd, root or journal read access.

--live-journal  after the deterministic checks, also inject unique OpenSSH
                authentication messages with logger -t sshd, run the real
                continuous sentinel-agent against journalctl, and verify the
                facts and incident through sentinel-api. Prints SKIP and exits
                successfully when journalctl/logger are unavailable or cannot
                write SYSLOG_IDENTIFIER=sshd.
EOF
}

for argument in "$@"; do
  case "$argument" in
    --live-journal) LIVE_JOURNAL=1 ;;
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
  echo "  SENTINEL_BIN_DIR=/path/to/target/release $0$([ "$LIVE_JOURNAL" -eq 1 ] && echo " --live-journal")" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-alpha-smoke.XXXXXX")"
API_PID=""
API_TOKEN=""
API_BASE=""
LIVE_AGENT_PID=""

cleanup() {
  local status=$?
  trap - EXIT
  if [[ -n "$API_PID" ]]; then
    kill -TERM "$API_PID" 2>/dev/null || true
    wait "$API_PID" 2>/dev/null || true
  fi
  if [[ -n "$LIVE_AGENT_PID" ]]; then
    kill -TERM "$LIVE_AGENT_PID" 2>/dev/null || true
    wait "$LIVE_AGENT_PID" 2>/dev/null || true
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

step "Replaying synthetic sudo execution demo"
EXEC_REPLAY_OUT="$("$BIN_DIR/sentinel-replay" --exec-demo --database "$TMP_DIR/exec-demo.db" --generation smoke-exec)" ||
  fail "sentinel-replay --exec-demo failed"
echo "$EXEC_REPLAY_OUT"
for expected in "admitted=6" "facts=6" "failed=0" "alerts=2" "incidents=1"; do
  if ! grep -q -- "$expected" <<<"$EXEC_REPLAY_OUT"; then
    fail "exec replay output is missing '$expected'"
  fi
done
ok "exec demo replay: admitted=6 facts=6 alerts=2 incidents=1"

step "Replaying synthetic Windows 4688 execution demo"
WIN_EXEC_REPLAY_OUT="$("$BIN_DIR/sentinel-replay" --win-exec-demo --database "$TMP_DIR/win-exec-demo.db" --generation smoke-win-exec)" ||
  fail "sentinel-replay --win-exec-demo failed"
echo "$WIN_EXEC_REPLAY_OUT"
for expected in "admitted=7" "facts=7" "failed=0" "alerts=3" "incidents=1"; do
  if ! grep -q -- "$expected" <<<"$WIN_EXEC_REPLAY_OUT"; then
    fail "win exec replay output is missing '$expected'"
  fi
done
ok "win exec demo replay: admitted=7 facts=7 alerts=3 incidents=1"

step "Replaying synthetic Windows 4663 protected-file demo"
WIN_FILE_REPLAY_OUT="$("$BIN_DIR/sentinel-replay" --win-file-demo --database "$TMP_DIR/win-file-demo.db" --generation smoke-win-file)" ||
  fail "sentinel-replay --win-file-demo failed"
echo "$WIN_FILE_REPLAY_OUT"
for expected in "admitted=9" "facts=9" "failed=0" "alerts=5" "incidents=1"; do
  if ! grep -q -- "$expected" <<<"$WIN_FILE_REPLAY_OUT"; then
    fail "win file replay output is missing '$expected'"
  fi
done
check_python "win file demo creates one filesystem incident with chain evidence and precursor role"   "$TMP_DIR/win-file-demo.db" <<'PY'
import sqlite3
import sys

connection = sqlite3.connect(sys.argv[1])
try:
    codes = dict(
        connection.execute(
            "SELECT code, COUNT(*) FROM fact GROUP BY code ORDER BY code"
        ).fetchall()
    )
    assert codes == {"4663": 6, "4688": 3}, codes
    incidents = connection.execute(
        "SELECT rule_family, host, account, severity, max_risk_score "
        "FROM incident"
    ).fetchall()
    assert incidents == [("filesystem", "lab-win-01", "j.doe", "high", 65)], incidents
    assert connection.execute("SELECT COUNT(*) FROM alert").fetchone()[0] == 5
    alerts = dict(
        connection.execute(
            "SELECT rule_id, COUNT(*) FROM alert GROUP BY rule_id"
        ).fetchall()
    )
    assert alerts == {
        "protected_file_change": 4,
        "elevation_to_protected_file": 1,
    }, alerts
    chain_id = connection.execute(
        "SELECT id FROM alert WHERE rule_id = 'elevation_to_protected_file'"
    ).fetchone()[0]
    evidence = connection.execute(
        "SELECT role, generation, record_id FROM alert_evidence "
        "WHERE alert_id = ? ORDER BY role",
        (chain_id,),
    ).fetchall()
    assert len(evidence) == 2, evidence
    assert [role for role, _, _ in evidence] == ["precursor", "trigger"], evidence
    suppressed = connection.execute(
        "SELECT COUNT(*) FROM alert WHERE rule_id = 'elevation_to_protected_file' "
        "AND risk_score = 65 AND matched_count = 2 AND source_ip = ''"
    ).fetchone()[0]
    assert suppressed == 1, suppressed
finally:
    connection.close()
PY
ok "win file demo replay: admitted=9 facts=9 alerts=5 incidents=1"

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

# ---------------------------------------------------------------------------
# 4. Optional real journald end-to-end check
# ---------------------------------------------------------------------------
live_journal_test() {
  step "Live journal end-to-end verification (--live-journal)"

  if ! command -v journalctl >/dev/null 2>&1 || ! command -v logger >/dev/null 2>&1; then
    echo "[skip] live journal: journalctl and logger are required" >&2
    return 0
  fi
  if ! journalctl --no-pager -o json -n 1 >/dev/null 2>&1; then
    echo "[skip] live journal: current user cannot read the systemd journal" >&2
    return 0
  fi

  local probe_id="sentinel-alpha-smoke-probe-$(date +%s)-$$"
  if ! logger -t sshd -p auth.info "$probe_id" 2>/dev/null; then
    echo "[skip] live journal: logger -t sshd could not write to the journal" >&2
    return 0
  fi

  local attempt probe_found=0 probe_json
  for ((attempt = 0; attempt < 30; attempt++)); do
    if probe_json="$(journalctl --no-pager -o json -n 200 --identifier=sshd 2>/dev/null)" &&
      python3 -c '
import json
import sys

marker = sys.argv[1]
found = False
for line in sys.stdin:
    try:
        entry = json.loads(line)
    except ValueError:
        continue
    if entry.get("SYSLOG_IDENTIFIER") == "sshd" and marker in str(entry.get("MESSAGE", "")):
        found = True
        break
sys.exit(0 if found else 1)
' "$probe_id" <<<"$probe_json"; then
      probe_found=1
      break
    fi
    sleep 0.1
  done
  if [[ "$probe_found" -ne 1 ]]; then
    echo "[skip] live journal: logger -t sshd did not produce SYSLOG_IDENTIFIER=sshd in the journal" >&2
    return 0
  fi
  ok "logger -t sshd emits SYSLOG_IDENTIFIER=sshd in the journal"

  local live_user="alpha-smoke-$(date +%s)-$$"
  local expected_host
  expected_host="$(hostname)"
  local live_db="$TMP_DIR/live.db"
  local live_stdout="$TMP_DIR/live-agent.stdout"
  local live_stderr="$TMP_DIR/live-agent.stderr"

  "$BIN_DIR/sentinel-agent" \
    --database "$live_db" \
    --generation live-smoke \
    --timeout-ms 200 \
    --min-coverage-hours 0 \
    --max-silence-hours 0 \
    >"$live_stdout" 2>"$live_stderr" &
  LIVE_AGENT_PID=$!

  local db_wait
  for ((db_wait = 0; db_wait < 50; db_wait++)); do
    if [[ -f "$live_db" ]] && kill -0 "$LIVE_AGENT_PID" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  if ! kill -0 "$LIVE_AGENT_PID" 2>/dev/null; then
    echo "--- live agent stderr ---" >&2
    cat "$live_stderr" >&2
    fail "continuous sentinel-agent exited before journal injection"
  fi
  # Give the collector time to open the source and record its initial tail
  # cursor before the first injected message arrives.
  sleep 1
  ok "continuous sentinel-agent started before journal injection"

  local seq
  for seq in 1 2 3 4 5; do
    logger -t sshd -p auth.info \
      "Failed password for $live_user from 203.0.113.45 port $((45100 + seq)) ssh2" ||
      fail "logger failed while injecting failure $seq"
    sleep 0.15
  done
  logger -t sshd -p auth.info \
    "Accepted password for $live_user from 203.0.113.45 port 45106 ssh2" ||
    fail "logger failed while injecting the accepted login"
  ok "injected 5 failed and 1 accepted SSH journal entries for $live_user"

  local live_port
  live_port="$(pick_port)" || fail "could not pick a free loopback port for live API"
  start_api "$live_db" "$TMP_DIR/live.token" "$live_port" "$TMP_DIR/live-api.log" ||
    fail "sentinel-api failed to start against the live database"
  ok "live API ready at http://127.0.0.1:$live_port"

  local events_path="/api/v1/events?account=${live_user}&code=1001,1002"
  local deadline=$((SECONDS + 20))
  local ready=0 events_status incidents_status
  while ((SECONDS < deadline)); do
    events_status="$(http_get "$events_path" "$TMP_DIR/live-events.json" \
      "$TMP_DIR/live-events.headers" 2>/dev/null)" || events_status=""
    incidents_status="$(http_get /api/v1/incidents "$TMP_DIR/live-incidents.json" \
      "$TMP_DIR/live-incidents.headers" 2>/dev/null)" || incidents_status=""
    if [[ "$events_status" == "200" && "$incidents_status" == "200" ]]; then
      if python3 - "$TMP_DIR/live-events.json" "$TMP_DIR/live-incidents.json" \
        "$live_user" "$expected_host" 2>/dev/null <<'PY'; then
import json
import sys

events = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
incidents = json.load(open(sys.argv[2], encoding="utf-8"))["items"]
user = sys.argv[3].lower()
host = sys.argv[4]
failures = [
    item
    for item in events
    if item["code"] == "1002" and str(item.get("account") or "").lower() == user
]
successes = [
    item
    for item in events
    if item["code"] == "1001" and str(item.get("account") or "").lower() == user
]
assert len(failures) >= 5, failures
assert len(successes) >= 1, successes
assert all(item["host"] == host for item in events), events
matching = [
    item
    for item in incidents
    if item.get("host") == host and str(item.get("account") or "").lower() == user
]
assert len(matching) == 1, matching
incident = matching[0]
assert incident["severity"] == "critical", incident
assert incident["alert_count"] == 1, incident
PY
        ready=1
        break
      fi
    fi
    sleep 0.25
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "--- live agent stderr ---" >&2
    tail -n 20 "$live_stderr" >&2 || true
    echo "--- live API log ---" >&2
    tail -n 20 "$TMP_DIR/live-api.log" >&2 || true
    fail "live journal facts/incident did not appear through the API within 20 seconds"
  fi

  kill -TERM "$LIVE_AGENT_PID" 2>/dev/null || true
  wait "$LIVE_AGENT_PID" 2>/dev/null || true
  LIVE_AGENT_PID=""
  ok "live sentinel-agent stopped with SIGTERM"

  fetch_http "live GET /api/v1/health" /api/v1/health \
    "$TMP_DIR/live-health.json" "$TMP_DIR/live-health.headers"
  check_python "live health reports linux.journal facts and no gaps" "$TMP_DIR/live-health.json" <<'PY'
import json
import sys

health = json.load(open(sys.argv[1], encoding="utf-8"))
assert health["source"] == "linux.journal", health
assert health["generation"] == "live-smoke", health
assert health["fact_count"] >= 6, health
assert health["open_gaps"] == 0, health
assert health["degraded_reason"] is None, health
PY

  fetch_http "live GET /api/v1/events filtered by injected user" "$events_path" \
    "$TMP_DIR/live-events.json" "$TMP_DIR/live-events.headers"
  fetch_http "live GET /api/v1/incidents" /api/v1/incidents \
    "$TMP_DIR/live-incidents.json" "$TMP_DIR/live-incidents.headers"

  local live_incident_id live_facts live_failures live_successes
  live_incident_id="$(python3 - "$TMP_DIR/live-incidents.json" "$live_user" \
    "$expected_host" <<'PY'
import json
import sys

incidents = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
user = sys.argv[2].lower()
host = sys.argv[3]
matching = [
    item
    for item in incidents
    if item.get("host") == host and str(item.get("account") or "").lower() == user
]
assert len(matching) == 1, matching
assert matching[0]["severity"] == "critical", matching[0]
assert matching[0]["alert_count"] == 1, matching[0]
print(matching[0]["id"])
PY
)"
  fetch_http "live GET /api/v1/incidents/$live_incident_id" \
    "/api/v1/incidents/$live_incident_id" \
    "$TMP_DIR/live-incident-detail.json" "$TMP_DIR/live-incident-detail.headers"
  check_python "live API shows unique-user facts on real host and one incident" \
    "$TMP_DIR/live-events.json" "$TMP_DIR/live-incident-detail.json" \
    "$live_user" "$expected_host" <<'PY'
import json
import sys

events = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
detail = json.load(open(sys.argv[2], encoding="utf-8"))
user = sys.argv[3].lower()
host = sys.argv[4]
failures = [
    item
    for item in events
    if item["code"] == "1002" and str(item.get("account") or "").lower() == user
]
successes = [
    item
    for item in events
    if item["code"] == "1001" and str(item.get("account") or "").lower() == user
]
assert len(failures) >= 5, failures
assert len(successes) >= 1, successes
assert all(item["host"] == host for item in events), events
assert all(str(item.get("account") or "").lower() == user for item in events), events
assert detail["incident"]["host"] == host, detail["incident"]
assert str(detail["incident"].get("account") or "").lower() == user, detail["incident"]
assert detail["incident"]["severity"] == "critical", detail["incident"]
alerts = detail["alerts"]
assert len(alerts) == 1, alerts
evidence = alerts[0]["evidence"]
assert len(evidence) == 6, evidence
roles = [item["role"] for item in evidence]
assert roles.count("trigger") == 1, roles
assert roles.count("failure") == 5, roles
PY

  read -r live_facts live_failures live_successes < <(python3 - \
    "$TMP_DIR/live-events.json" "$live_user" <<'PY'
import json
import sys

items = json.load(open(sys.argv[1], encoding="utf-8"))["items"]
user = sys.argv[2].lower()
print(
    len(items),
    sum(1 for item in items if item["code"] == "1002" and str(item.get("account") or "").lower() == user),
    sum(1 for item in items if item["code"] == "1001" and str(item.get("account") or "").lower() == user),
)
PY
)
  ok "live journal: user=$live_user host=$expected_host facts=$live_facts failures=$live_failures successes=$live_successes incidents=1"
  echo "[note] injected journal entries are left in journald; the unique account name prevents collisions on later runs"

  stop_api
}

if [[ "$LIVE_JOURNAL" -eq 1 ]]; then
  live_journal_test
fi

echo "SMOKE OK"
