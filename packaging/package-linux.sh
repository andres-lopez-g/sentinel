#!/usr/bin/env bash
# Build the Sentinel Linux x86_64 release tarball and checksum file.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd -- "$SCRIPT_DIR/.." && pwd)"

BIN_DIR=""
REF_NAME="${GITHUB_REF_NAME:-}"
OUTPUT_DIR="$ROOT_DIR/dist"
BINARIES=(sentinel-agent sentinel-api sentinel-replay sentinel-backup sentinel-bench sentinel-ui)

usage() {
    cat <<'EOF'
usage: packaging/package-linux.sh [OPTIONS]

Stage the six Sentinel Linux binaries (including the Rune desktop UI), systemd units, installer, README,
LICENSE, CHANGELOG and docs into:
  sentinel-<ref>-linux-x86_64/bin/
  sentinel-<ref>-linux-x86_64/packaging/systemd/...
and write:
  <output-dir>/sentinel-<ref>-linux-x86_64.tar.gz
  <output-dir>/SHA256SUMS

Options:
  --bin-dir DIR    Directory containing the release binaries
                   (default: $CARGO_TARGET_DIR/release or target/release)
  --ref-name REF   Release/tag name used in the archive name
                   (default: $GITHUB_REF_NAME or v<crate version>)
  --output-dir DIR Directory for the tarball and SHA256SUMS (default: dist/)
  -h, --help       Print this help and exit

Example:
  cargo build --release --locked -p sentinel-agent --bins
  cargo build --release --locked -p sentinel-api
  CARGO_TARGET_DIR="$PWD/target" cargo build --release --locked --manifest-path apps/ui/Cargo.toml
  packaging/package-linux.sh --ref-name v0.1.0-alpha.3
  (cd dist && sha256sum -c SHA256SUMS)
EOF
}

die() {
    printf 'package-linux.sh: error: %s\n' "$*" >&2
    exit 1
}

while (($# > 0)); do
    case "$1" in
        --bin-dir)
            (($# >= 2)) || die "--bin-dir needs a value"
            BIN_DIR="$2"
            shift 2
            ;;
        --ref-name)
            (($# >= 2)) || die "--ref-name needs a value"
            REF_NAME="$2"
            shift 2
            ;;
        --output-dir)
            (($# >= 2)) || die "--output-dir needs a value"
            OUTPUT_DIR="$2"
            shift 2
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

if [[ -z "$REF_NAME" ]]; then
    version="$(awk -F'"' '/^version = "/ { print $2; exit }' "$ROOT_DIR/apps/api/Cargo.toml")"
    [[ -n "$version" ]] || die "could not read workspace version from apps/api/Cargo.toml"
    REF_NAME="v${version}"
fi
[[ "$REF_NAME" =~ ^[A-Za-z0-9._+-]+$ ]] || die "ref name must be a single safe path component: $REF_NAME"

if [[ -z "$BIN_DIR" ]]; then
    BIN_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}/release"
fi

for binary in "${BINARIES[@]}"; do
    [[ -f "$BIN_DIR/$binary" && -x "$BIN_DIR/$binary" ]] ||
        die "missing executable $BIN_DIR/$binary; run cargo build --release first"
done
for unit in sentinel-agent.service sentinel-api.service; do
    [[ -f "$ROOT_DIR/packaging/systemd/$unit" ]] || die "missing unit $ROOT_DIR/packaging/systemd/$unit"
done
[[ -f "$ROOT_DIR/CHANGELOG.md" ]] || die "missing $ROOT_DIR/CHANGELOG.md"

archive_name="sentinel-${REF_NAME}-linux-x86_64"
stage="$(mktemp -d "${TMPDIR:-/tmp}/sentinel-package.XXXXXX")"
cleanup() { rm -rf -- "$stage"; }
trap cleanup EXIT

bundle="$stage/$archive_name"
install -d -m 0755 "$bundle/bin" "$bundle/packaging/systemd" "$bundle/docs"
for binary in "${BINARIES[@]}"; do
    install -m 0755 "$BIN_DIR/$binary" "$bundle/bin/$binary"
done
for unit in "$ROOT_DIR"/packaging/systemd/*.service; do
    install -m 0644 "$unit" "$bundle/packaging/systemd/"
done
install -m 0755 "$ROOT_DIR/packaging/systemd/install.sh" "$bundle/packaging/systemd/install.sh"
install -m 0644 "$ROOT_DIR/packaging/systemd/README.md" "$bundle/packaging/systemd/README.md"
install -m 0644 "$ROOT_DIR/README.md" "$bundle/README.md"
install -m 0644 "$ROOT_DIR/LICENSE" "$bundle/LICENSE"
install -m 0644 "$ROOT_DIR/CHANGELOG.md" "$bundle/CHANGELOG.md"
for document in "$ROOT_DIR"/docs/*.md; do
    install -m 0644 "$document" "$bundle/docs/"
done

install -d -m 0755 "$OUTPUT_DIR"
archive="$OUTPUT_DIR/${archive_name}.tar.gz"
tar --sort=name --owner=0 --group=0 --numeric-owner \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" -C "$stage" -cf - "$archive_name" |
    gzip -n >"$archive"
(
    cd "$OUTPUT_DIR"
    sha256sum "$(basename "$archive")" >SHA256SUMS
)

printf 'archive=%s\n' "$archive"
printf 'checksums=%s\n' "$OUTPUT_DIR/SHA256SUMS"
