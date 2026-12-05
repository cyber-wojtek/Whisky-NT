#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -Eeuo pipefail

# Whisky-NT Windows media preparation. The identifier and build are deliberate
# constants. Changing them requires a reviewed update to this script and README.
readonly UUP_ID="fecdba26-1a88-4564-8b2e-4c2853eb9bf0"
readonly EXPECTED_ARCH="amd64"
readonly EXPECTED_BUILD="19045.6456"
readonly EXPECTED_TITLE="Feature update to Windows 10, version 22H2 (19045.6456)"
readonly API_URL="https://api.uupdump.net/get.php?id=${UUP_ID}"
readonly PACKAGE_URL="https://uupdump.net/get.php?id=${UUP_ID}&pack=en-us&edition=professional&autodl=2"

output_dir="${WHISKY_WINDOWS_DIR:-${PWD}/windows}"
install_dependencies="${INSTALL_DEPENDENCIES:-0}"
keep_work="${KEEP_UUP_WORK:-1}"

die() { printf 'download-windows-iso.sh: %s\n' "$*" >&2; exit 1; }
info() { printf 'download-windows-iso.sh: %s\n' "$*"; }
usage() {
    cat <<'EOF'
Usage: scripts/download-windows-iso.sh [--output-dir DIR] [--clean-work]

Downloads and converts the fixed UUP Dump identifier for Windows 10 22H2,
build 19045.6456, AMD64. The default output directory is ./windows.

Environment:
  WHISKY_WINDOWS_DIR       Default output directory.
  INSTALL_DEPENDENCIES=1   Install missing Debian/Ubuntu packages with apt.
  KEEP_UUP_WORK=0          Remove the downloaded converter workspace on success.
EOF
}
while (($#)); do
    case "$1" in
        --output-dir) (($# >= 2)) || die "--output-dir requires a directory"; output_dir=$2; shift 2 ;;
        --clean-work) keep_work=0; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

need_commands=(curl python3 unzip)
converter_commands=(aria2c 7z xorriso cabextract wimlib-imagex)
missing=()
for command in "${need_commands[@]}" "${converter_commands[@]}"; do
    command -v "$command" >/dev/null 2>&1 || missing+=("$command")
done
if ((${#missing[@]})); then
    if [[ "$install_dependencies" == 1 ]] && command -v apt-get >/dev/null 2>&1; then
        apt=(apt-get)
        if [[ ${EUID} -ne 0 ]]; then
            command -v sudo >/dev/null 2>&1 || die "missing ${missing[*]}; install dependencies or use INSTALL_DEPENDENCIES=1 with sudo"
            apt=(sudo apt-get)
        fi
        "${apt[@]}" update
        "${apt[@]}" install -y curl python3 unzip aria2 p7zip-full xorriso cabextract wimtools
    else
        die "missing commands: ${missing[*]}. Install them or rerun with INSTALL_DEPENDENCIES=1 on Debian/Ubuntu"
    fi
fi

mkdir -p "$output_dir"
output_dir=$(cd "$output_dir" && pwd)
work_dir="$output_dir/uup-${UUP_ID}"
package="$work_dir/uup-converter.zip"
metadata="$output_dir/Windows-10-22H2-${EXPECTED_BUILD}-amd64.json"
iso="$output_dir/Windows-10-22H2-${EXPECTED_BUILD}-amd64.iso"
mkdir -p "$work_dir"

api_json="$work_dir/api.json"
info "checking UUP Dump identifier ${UUP_ID}"
curl --fail --location --retry 8 --retry-all-errors --retry-delay 3 \
    --user-agent 'Whisky-NT/0.1' --output "$api_json.part" "$API_URL" \
    || die "UUP Dump metadata request failed"
mv -f "$api_json.part" "$api_json"
python3 - "$api_json" "$EXPECTED_ARCH" "$EXPECTED_BUILD" "$EXPECTED_TITLE" <<'PY'
import json, sys
path, expected_arch, expected_build, expected_title = sys.argv[1:]
with open(path, encoding='utf-8') as stream:
    response = json.load(stream).get('response', {})
actual = (response.get('arch'), response.get('build'), response.get('updateName'))
expected = (expected_arch, expected_build, expected_title)
if actual != expected:
    raise SystemExit(f'fixed UUP identifier resolved to {actual!r}, expected {expected!r}')
print(f'confirmed {response["updateName"]} ({response["arch"]})')
PY

if [[ -s "$iso" && -s "$metadata" ]]; then
    if python3 - "$metadata" "$iso" "$UUP_ID" "$EXPECTED_BUILD" "$EXPECTED_ARCH" <<'PY'
import hashlib, json, sys
metadata, iso, expected_id, expected_build, expected_arch = sys.argv[1:]
with open(metadata, encoding='utf-8') as stream: data=json.load(stream)
digest=hashlib.sha256()
with open(iso, 'rb') as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b''): digest.update(chunk)
digest=digest.hexdigest()
ok=(data.get('uup_id') == expected_id and data.get('build') == expected_build and
    data.get('arch') == expected_arch and data.get('iso_sha256') == digest)
raise SystemExit(0 if ok else 1)
PY
    then
        info "verified existing ISO and metadata: $iso"
        exit 0
    fi
    die "existing ISO metadata does not match the fixed build; remove it only if you intend to restart"
fi

info "downloading the fixed UUP converter package (resumable)"
curl --fail --location --retry 8 --retry-all-errors --retry-delay 3 \
    --continue-at - --user-agent 'Whisky-NT/0.1' --output "$package.part" "$PACKAGE_URL" \
    || die "UUP converter package download failed; rerun to resume"
mv -f "$package.part" "$package"
unzip -tq "$package" >/dev/null || die "downloaded converter package failed ZIP verification"
unzip -q -o "$package" -d "$work_dir/converter"
converter="$work_dir/converter/uup_download_linux.sh"
[[ -f "$converter" ]] || die "UUP package did not contain uup_download_linux.sh"
chmod +x "$converter"

info "running the UUP Dump Linux converter"
(cd "$work_dir/converter" && bash ./uup_download_linux.sh) \
    || die "UUP conversion failed; retain $work_dir and inspect its logs"

mapfile -t isos < <(find "$work_dir/converter" -type f -iname '*.iso' -size +100M -print)
[[ ${#isos[@]} -eq 1 ]] || die "expected exactly one converted ISO, found ${#isos[@]}"
candidate=${isos[0]}
xorriso -indev "$candidate" -toc >/dev/null 2>&1 \
    || die "converted output is not a readable ISO image"
cp -- "$candidate" "$iso.part"
mv -f "$iso.part" "$iso"
iso_sha256=$(sha256sum "$iso" | awk '{print $1}')
python3 - "$metadata" "$iso_sha256" <<PY
import json, sys
path, iso_sha256 = sys.argv[1:]
data = {
    "uup_id": "${UUP_ID}",
    "title": "${EXPECTED_TITLE}",
    "arch": "${EXPECTED_ARCH}",
    "build": "${EXPECTED_BUILD}",
    "iso": "$(basename "$iso")",
    "iso_sha256": iso_sha256,
    "source_api": "${API_URL}",
    "source_package": "${PACKAGE_URL}"
}
with open(path, 'w', encoding='utf-8') as stream:
    json.dump(data, stream, indent=2, sort_keys=True)
    stream.write('\n')
PY
[[ -s "$metadata" && -s "$iso" ]] || die "ISO output verification failed"
if [[ "$keep_work" != 1 ]]; then
    rm -rf -- "$work_dir"
fi
info "verified ISO: $iso"
info "metadata: $metadata"
