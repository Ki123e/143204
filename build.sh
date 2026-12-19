#!/usr/bin/env bash
# Build the CVE-2026-143204 arm64 Android exploit with the latest stable
# Android NDK.  All generated files stay inside this repository.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

log() { printf '[build] %s\n' "$*" >&2; }

find_latest_ndk_url() {
    python3 - <<'PY'
import re
import urllib.request

xml = urllib.request.urlopen(
    "https://dl.google.com/android/repository/repository2-3.xml",
    timeout=60).read().decode("utf-8", "replace")
best = None
for m in re.finditer(
        r'<remotePackage path="ndk;([^"]+)"[^>]*>(.*?)</remotePackage>',
        xml, re.S):
    version, body = m.group(1), m.group(2)
    if "<preview>" in body:
        continue
    urls = re.findall(r"<url>([^<]+linux[^<]*)</url>", body)
    url = next((u for u in urls if "linux-x86_64" in u),
               next((u for u in urls if u.startswith("android-ndk-")), None))
    if not url or any(tag in url.lower() for tag in ("beta", "rc", "alpha")):
        continue
    if not url.startswith("http"):
        url = "https://dl.google.com/android/repository/" + url
    key = tuple(int(x) for x in re.findall(r"\d+", version))
    if best is None or key > best[0]:
        best = (key, version, url)
print(best[2] if best else "")
PY
}

NDK=""
if [[ "${UAR_FORCE_LATEST_NDK:-0}" != "1" ]]; then
    NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
fi
if [[ -z "${NDK}" || ! -d "${NDK}" ]]; then
    log "Resolving latest stable NDK from Google (force=${UAR_FORCE_LATEST_NDK:-0})"
    URL="$(find_latest_ndk_url)"
    [[ -n "${URL}" ]] || { echo "could not resolve NDK URL" >&2; exit 1; }
    log "NDK package: ${URL}"
    mkdir -p build/ndk
    ZIP="build/ndk/$(basename "${URL}")"
    if [[ ! -s "${ZIP}" ]]; then
        curl -fL --retry 3 --retry-delay 3 -o "${ZIP}" "${URL}"
    fi
    if [[ ! -d build/ndk/ndk ]]; then
        log "Unpacking NDK"
        rm -rf build/ndk/ndk build/ndk/unpack
        mkdir -p build/ndk/unpack
        unzip -q "${ZIP}" -d build/ndk/unpack
        mv build/ndk/unpack/android-ndk-* build/ndk/ndk
    fi
    NDK="$ROOT/build/ndk/ndk"
fi

HOST_TAG="linux-x86_64"
if [[ "$(uname -s)" == "Darwin" ]]; then
    HOST_TAG="darwin-x86_64"
fi
BIN="${NDK}/toolchains/llvm/prebuilt/${HOST_TAG}/bin"
[[ -d "${BIN}" ]] || { echo "NDK toolchain missing: ${BIN}" >&2; exit 1; }

CC_NAME="$(find "${BIN}" -maxdepth 1 -name 'aarch64-linux-android[0-9]*-clang' \
    -printf '%f\n' | sort -V | tail -1)"
[[ -n "${CC_NAME}" ]] || { echo "aarch64 Android clang wrapper not found" >&2; exit 1; }
CC="${BIN}/${CC_NAME}"

log "NDK=${NDK}"
log "CC=${CC}"
"${CC}" --version | head -2
API="$(basename "${CC}" | sed -E 's/^aarch64-linux-android([0-9]+)-clang$/\1/')"
log "Android API level: ${API}"

mkdir -p build
CFLAGS=(-O2 -static -Wall -Wextra -Wno-unused-parameter -pthread)
log "Compiling"
"${CC}" "${CFLAGS[@]}" -o build/uar src/uar.c src/profile.c
cp -f profiles/g84df9a-6.12.81-cve143204-profile.json build/uar_profile.json
cp -f tools/run_143204.sh build/run_143204.sh
cp -f device/g84df9a/ksyms.txt build/ksyms_raw.txt
chmod 755 build/uar build/run_143204.sh

if command -v file >/dev/null 2>&1; then
    file build/uar
fi
READELF="$(command -v llvm-readelf || true)"
if [[ -z "${READELF}" ]]; then
    READELF="$(find "${BIN}" -maxdepth 1 -name 'llvm-readelf' | head -1)"
fi
if [[ -n "${READELF}" && -x "${READELF}" ]]; then
    "${READELF}" -h build/uar | sed -n '1,20p'
fi

{
    printf 'target_release=6.12.81-android16-6-g84df9a467c3b-abogki592481371-4k\n'
    printf 'ndk=%s\n' "${NDK}"
    printf 'android_api=%s\n' "${API}"
    printf 'cc=%s\n' "${CC}"
    "${CC}" --version | head -1 | sed 's/^/clang=/'
    printf 'git_commit='
    git -C "$ROOT" rev-parse HEAD 2>/dev/null || printf 'unknown\n'
    sha256sum build/uar build/uar_profile.json build/run_143204.sh \
        build/ksyms_raw.txt
} > build/build-info.txt

log "Build complete: build/uar"
ls -lh build/uar build/uar_profile.json build/run_143204.sh \
    build/ksyms_raw.txt build/build-info.txt
