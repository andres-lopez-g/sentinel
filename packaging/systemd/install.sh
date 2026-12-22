#!/usr/bin/env bash
# Install Sentinel Linux local-profile binaries, service account and systemd units.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

PREFIX="/usr/local"
BIN_DIR=""
UNIT_DIR="/etc/systemd/system"
ENABLE=0
START=0
NO_SYSTEMD=0
SKIP_USER=0
BINARIES=(sentinel-agent sentinel-api sentinel-replay sentinel-backup sentinel-bench)
UI_BINARY=sentinel-ui
UNITS=(sentinel-agent.service sentinel-api.service)

usage() {
    cat <<'EOF'
usage: packaging/systemd/install.sh [OPTIONS]

Install the Sentinel Linux alpha binaries and systemd units. Run as root
(for example with sudo) when installing into /usr/local or /etc/systemd/system.

Options:
  --prefix DIR     Installation prefix; binaries go to DIR/bin (default /usr/local)
  --bin-dir DIR    Install binaries directly into DIR (overrides --prefix)
  --unit-dir DIR   Install systemd units into DIR (default /etc/systemd/system)
  --enable         Reload systemd, enable both units and start them now
  --start          Reload systemd and start both units without enabling them
  --no-systemd     Do not install or activate systemd units
  --skip-user      Do not create/adjust the sentinel service account (tests/staging)
  -h, --help       Print this help and exit

The script looks for the five core release binaries (plus the optional native
desktop UI binary sentinel-ui) in ROOT/bin (tarball layout), then
$CARGO_TARGET_DIR/release, then ROOT/target/release. sentinel-ui is installed
when present; a partial build without it prints a warning and installs the five
service binaries. No systemd unit is installed for the desktop UI.

It never creates, modifies or removes /var/lib/sentinel, sentinel.db or the
API token file. systemd's StateDirectory=sentinel creates the state directory
owned by sentinel on first service start.

By default the units are installed and systemd is reloaded when it is running,
but the services are NOT enabled or started. Pass --enable to enable and start
them, or --start to start them without enabling.
EOF
}

info() { printf 'install.sh: %s\n' "$*"; }
warn() { printf 'install.sh: warning: %s\n' "$*" >&2; }
die() {
    printf 'install.sh: error: %s\n' "$*" >&2
    exit 1
}

while (($# > 0)); do
    case "$1" in
        --prefix)
            (($# >= 2)) || die "--prefix needs a value"
            PREFIX="$2"
            shift 2
            ;;
        --bin-dir)
            (($# >= 2)) || die "--bin-dir needs a value"
            BIN_DIR="$2"
            shift 2
            ;;
        --unit-dir)
            (($# >= 2)) || die "--unit-dir needs a value"
            UNIT_DIR="$2"
            shift 2
            ;;
        --enable)
            ENABLE=1
            shift
            ;;
        --start)
            START=1
            shift
            ;;
        --no-systemd)
            NO_SYSTEMD=1
            shift
            ;;
        --skip-user)
            SKIP_USER=1
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            die "unknown option $1"
            ;;
    esac
done

if [[ -z "$BIN_DIR" ]]; then
    BIN_DIR="${PREFIX%/}/bin"
fi

find_bin_dir() {
    local candidate
    local fallback=""
    local candidates=("$ROOT_DIR/bin")
    if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
        candidates+=("$CARGO_TARGET_DIR/release")
    fi
    candidates+=("$ROOT_DIR/target/release")
    for candidate in "${candidates[@]}"; do
        local complete=1
        for binary in "${BINARIES[@]}"; do
            if [[ ! -f "$candidate/$binary" || ! -x "$candidate/$binary" ]]; then
                complete=0
                break
            fi
        done
        if ((complete == 1)); then
            if [[ -f "$candidate/$UI_BINARY" && -x "$candidate/$UI_BINARY" ]]; then
                printf '%s\n' "$candidate"
                return 0
            fi
            if [[ -z "$fallback" ]]; then
                fallback="$candidate"
            fi
        fi
    done
    if [[ -n "$fallback" ]]; then
        printf '%s\n' "$fallback"
        return 0
    fi
    return 1
}

SOURCE_BIN_DIR="$(find_bin_dir)" || die "release binaries not found (${BINARIES[*]}); build with 'cargo build --release -p sentinel-agent -p sentinel-api' or use the packaged tarball"

for binary in "${BINARIES[@]}"; do
    [[ -x "$SOURCE_BIN_DIR/$binary" ]] || die "missing executable $SOURCE_BIN_DIR/$binary"
done

# Create the service account only when needed and only as root.
if ((SKIP_USER == 0)); then
    if id -u sentinel >/dev/null 2>&1; then
        info "service user sentinel already exists; leaving it unchanged"
    else
        if [[ "$(id -u)" -ne 0 ]]; then
            die "creating the sentinel user requires root; re-run with sudo or pass --skip-user"
        fi
        if ! getent group sentinel >/dev/null 2>&1; then
            groupadd --system sentinel
            info "created system group sentinel"
        fi
        useradd --system --gid sentinel --no-create-home \
            --home-dir /var/lib/sentinel --shell /usr/sbin/nologin sentinel
        info "created system user sentinel"
    fi
    if [[ "$(id -u)" -eq 0 ]] && getent group systemd-journal >/dev/null 2>&1; then
        if ! usermod -aG systemd-journal sentinel; then
            warn "could not add sentinel to systemd-journal; the unit also grants it via SupplementaryGroups="
        fi
        info "added sentinel to systemd-journal for manual diagnostics"
    fi
else
    info "skipping sentinel user setup (--skip-user)"
fi

if ! install -d -m 0755 "$BIN_DIR" 2>/dev/null; then
    die "cannot create $BIN_DIR; run with sudo or choose a writable --prefix/--bin-dir"
fi
for binary in "${BINARIES[@]}"; do
    if ! install -m 0755 "$SOURCE_BIN_DIR/$binary" "$BIN_DIR/$binary" 2>/dev/null; then
        die "cannot install $BIN_DIR/$binary; run with sudo or choose a writable --prefix/--bin-dir"
    fi
done
if [[ -f "$SOURCE_BIN_DIR/$UI_BINARY" && -x "$SOURCE_BIN_DIR/$UI_BINARY" ]]; then
    if ! install -m 0755 "$SOURCE_BIN_DIR/$UI_BINARY" "$BIN_DIR/$UI_BINARY" 2>/dev/null; then
        die "cannot install $BIN_DIR/$UI_BINARY; run with sudo or choose a writable --prefix/--bin-dir"
    fi
    info "installed ${#BINARIES[@]} service binaries and $UI_BINARY into $BIN_DIR"
else
    warn "$UI_BINARY not found in $SOURCE_BIN_DIR; skipping the native desktop UI (use a full release tarball or build apps/ui)"
    info "installed ${#BINARIES[@]} service binaries into $BIN_DIR"
fi

systemd_running() {
    [[ -d /run/systemd/system ]]
}

if ((NO_SYSTEMD == 1)); then
    info "skipping systemd unit installation (--no-systemd)"
else
    for unit in "${UNITS[@]}"; do
        [[ -f "$SCRIPT_DIR/$unit" ]] || die "missing unit file $SCRIPT_DIR/$unit"
    done
    if ! install -d -m 0755 "$UNIT_DIR" 2>/dev/null; then
        die "cannot create $UNIT_DIR; run with sudo or pass --no-systemd"
    fi
    escaped_bin_dir="${BIN_DIR//\\/\\\\}"
    escaped_bin_dir="${escaped_bin_dir//&/\\&}"
    escaped_bin_dir="${escaped_bin_dir//|/\\|}"
    for unit in "${UNITS[@]}"; do
        if [[ "$BIN_DIR" == "/usr/local/bin" ]]; then
            if ! install -m 0644 "$SCRIPT_DIR/$unit" "$UNIT_DIR/$unit" 2>/dev/null; then
                die "cannot install $UNIT_DIR/$unit; run with sudo or pass --no-systemd"
            fi
        else
            # Units default to /usr/local/bin; rewrite ExecStart for custom prefixes.
            tmp_unit="$(mktemp "${TMPDIR:-/tmp}/sentinel-unit.XXXXXX")"
            if ! sed "s|/usr/local/bin/|${escaped_bin_dir}/|g" "$SCRIPT_DIR/$unit" >"$tmp_unit" ||
                ! install -m 0644 "$tmp_unit" "$UNIT_DIR/$unit" 2>/dev/null; then
                rm -f -- "$tmp_unit"
                die "cannot install $UNIT_DIR/$unit; run with sudo or pass --no-systemd"
            fi
            rm -f -- "$tmp_unit"
        fi
    done
    info "installed systemd units into $UNIT_DIR"

    if [[ "$UNIT_DIR" != "/etc/systemd/system" ]]; then
        info "installed units into custom directory $UNIT_DIR; skipping systemctl actions"
    elif ! command -v systemctl >/dev/null 2>&1; then
        warn "systemctl not found; units installed but not reloaded or enabled"
    elif ! systemd_running; then
        warn "systemd is not running (for example in a container); units installed but not reloaded or started"
    else
        systemctl daemon-reload
        info "reloaded systemd units"
        if ((ENABLE == 1 || START == 1)); then
            if ((ENABLE == 1)); then
                systemctl enable --now "${UNITS[@]}"
                info "enabled and started ${UNITS[*]}"
            else
                systemctl start "${UNITS[@]}"
                info "started ${UNITS[*]} (not enabled)"
            fi
        else
            info "units were not enabled or started; pass --enable to enable and start them on boot"
        fi
    fi
fi

info "done; database and API token under /var/lib/sentinel were not touched"
