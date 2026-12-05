#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -Eeuo pipefail

# TEMPORARY PREPARATION SCRIPT. This layout is intended to be superseded by a
# dedicated Windows-file staging tool once Whisky's fixture ABI is stable.
readonly EXPECTED_BUILD="19045.6456"
readonly EXPECTED_ARCH="amd64"
readonly EXPECTED_UUP_ID="fecdba26-1a88-4564-8b2e-4c2853eb9bf0"

output_dir="${WHISKY_WINDOWS_DIR:-${PWD}/windows}"
iso=""
image_index="${WINDOWS_IMAGE_INDEX:-1}"
allow_unverified="${ALLOW_UNVERIFIED_ISO:-0}"

die() { printf 'extract-windows-files.sh: %s\n' "$*" >&2; exit 1; }
info() { printf 'extract-windows-files.sh: %s\n' "$*"; }
usage() {
    cat <<'EOF'
Usage: scripts/extract-windows-files.sh --iso PATH [--output-dir DIR] [--image-index N]

Extracts the selected install.wim/install.esd image into DIR/C/Windows and
copies the PE inputs currently required by Whisky into DIR/files. DIR defaults
to ./windows. The ISO must have metadata from download-windows-iso.sh unless
ALLOW_UNVERIFIED_ISO=1 is explicitly set.
EOF
}
while (($#)); do
    case "$1" in
        --iso) (($# >= 2)) || die "--iso requires a path"; iso=$2; shift 2 ;;
        --output-dir) (($# >= 2)) || die "--output-dir requires a directory"; output_dir=$2; shift 2 ;;
        --image-index) (($# >= 2)) || die "--image-index requires a number"; image_index=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[[ -n "$iso" ]] || die "--iso is required"
[[ -f "$iso" ]] || die "ISO does not exist: $iso"
[[ "$image_index" =~ ^[0-9]+$ ]] || die "image index must be numeric"

missing=()
for command in 7z wimlib-imagex xorriso sha256sum python3; do
    command -v "$command" >/dev/null 2>&1 || missing+=("$command")
done
((${#missing[@]} == 0)) || die "missing commands: ${missing[*]}. Install p7zip, wimtools, xorriso, and Python 3"

output_dir=$(mkdir -p "$output_dir" && cd "$output_dir" && pwd)
iso=$(cd "$(dirname "$iso")" && pwd)/$(basename "$iso")
metadata="${iso%.iso}.json"
if [[ "$allow_unverified" != 1 ]]; then
    [[ -f "$metadata" ]] || die "missing ISO metadata $metadata; use download-windows-iso.sh or set ALLOW_UNVERIFIED_ISO=1 explicitly"
    python3 - "$metadata" "$iso" "$EXPECTED_UUP_ID" "$EXPECTED_BUILD" "$EXPECTED_ARCH" <<'PY'
import hashlib, json, sys
metadata, iso, expected_id, expected_build, expected_arch = sys.argv[1:]
with open(metadata, encoding='utf-8') as stream: data=json.load(stream)
digest=hashlib.sha256()
with open(iso, 'rb') as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b''): digest.update(chunk)
digest=digest.hexdigest()
actual=(data.get('uup_id'),data.get('build'),data.get('arch'),data.get('iso_sha256'))
expected=(expected_id,expected_build,expected_arch,digest)
if actual != expected:
    raise SystemExit(f'ISO metadata mismatch: {actual!r} != {expected!r}')
PY
fi
xorriso -indev "$iso" -toc >/dev/null 2>&1 || die "ISO is not readable"

staging="$output_dir/.extract-${EXPECTED_BUILD}"
root_parent="$output_dir/C"
windows_root="$root_parent/Windows"
files_root="$output_dir/files"
mkdir -p "$staging/iso" "$root_parent" "$files_root"
if [[ ! -f "$staging/iso/sources/install.wim" && ! -f "$staging/iso/sources/install.esd" ]]; then
    info "extracting ISO contents into $staging/iso"
    7z x -y -o"$staging/iso" "$iso" >/dev/null || die "ISO extraction failed"
fi
image=""
[[ -f "$staging/iso/sources/install.wim" ]] && image="$staging/iso/sources/install.wim"
[[ -n "$image" || ! -f "$staging/iso/sources/install.esd" ]] || image="$staging/iso/sources/install.esd"
[[ -n "$image" ]] || die "ISO has no sources/install.wim or sources/install.esd"
info "available Windows images"
wimlib-imagex info "$image" | sed -n '1,100p'
rm -rf -- "$windows_root"
mkdir -p "$root_parent"
info "extracting image index $image_index into $root_parent"
wimlib-imagex extract "$image" "$image_index" --dest-dir="$root_parent" --no-acls --no-sparse \
    || die "Windows image extraction failed"
[[ -d "$windows_root/System32" ]] || die "selected image did not produce C/Windows/System32"

declare -a required=(
    'System32/ntoskrnl.exe'
    'System32/hal.dll'
    'System32/ntdll.dll'
    'System32/PSHED.DLL'
    'System32/drivers/wmilib.sys'
    'System32/drivers/partmgr.sys'
    'System32/drivers/acpi.sys'
    'System32/drivers/WppRecorder.sys'
    'System32/drivers/null.sys'
    'System32/drivers/hwpolicy.sys'
    'INF/errata.inf'
)
for relative in "${required[@]}"; do
    [[ -s "$windows_root/$relative" ]] || die "required Windows file is missing: C/Windows/$relative"
    mkdir -p "$files_root/$(dirname "$relative")"
    cp -f -- "$windows_root/$relative" "$files_root/$relative"
done
printf '%s\n' "# Whisky-NT Windows PE inputs for Windows 10 22H2 build ${EXPECTED_BUILD} (${EXPECTED_ARCH})" > "$files_root/MANIFEST.txt"
printf '%s\n' "# Full extracted root: $windows_root" >> "$files_root/MANIFEST.txt"
for relative in "${required[@]}"; do
    sha256sum "$windows_root/$relative" | sed "s#  $windows_root/#  #" >> "$files_root/MANIFEST.txt"
done
cat > "$output_dir/README.txt" <<EOF
This directory contains user-supplied Windows test material for Whisky-NT.
The extracted root used by driver_graph_test is $windows_root.
The selected image index was $image_index from $(basename "$image").
The files directory contains the exact PE inputs currently required by the tests.
These files are proprietary Windows material and must remain outside Git.
EOF
info "prepared Windows root: $windows_root"
info "prepared PE inputs: $files_root"
