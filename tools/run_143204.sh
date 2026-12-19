#!/usr/bin/env bash
# Host-side helper: push the build to /data/local/tmp and launch it in the
# required shell domain (uid 2000, seccomp 0).
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
ADB="${ADB:-adb}"
if [[ -z "${UAR:-}" ]]; then
    if [[ -x "$DIR/uar" ]]; then UAR="$DIR/uar"; else UAR="$DIR/../build/uar"; fi
fi
if [[ -z "${PROFILE:-}" ]]; then
    if [[ -f "$DIR/uar_profile.json" ]]; then
        PROFILE="$DIR/uar_profile.json"
    else
        PROFILE="$DIR/../build/uar_profile.json"
    fi
fi
if [[ -z "${KSYMS:-}" ]]; then
    if [[ -f "$DIR/ksyms_raw.txt" ]]; then
        KSYMS="$DIR/ksyms_raw.txt"
    elif [[ -f "$DIR/../build/ksyms_raw.txt" ]]; then
        KSYMS="$DIR/../build/ksyms_raw.txt"
    elif [[ -f "$DIR/../device/g84df9a/ksyms.txt" ]]; then
        KSYMS="$DIR/../device/g84df9a/ksyms.txt"
    fi
fi

command -v "$ADB" >/dev/null || { echo "adb not found" >&2; exit 1; }
[[ -x "$UAR" ]] || { echo "missing $UAR (run ./build.sh)" >&2; exit 1; }
[[ -f "$PROFILE" ]] || { echo "missing $PROFILE" >&2; exit 1; }

"$ADB" push "$UAR" /data/local/tmp/uar >/dev/null
"$ADB" push "$PROFILE" /data/local/tmp/uar_profile.json >/dev/null
if [[ -n "${KSYMS:-}" && -f "$KSYMS" ]]; then
    "$ADB" push "$KSYMS" /data/local/tmp/ksyms_raw.txt >/dev/null
fi
"$ADB" shell chmod 755 /data/local/tmp/uar

mode="${1:-shell}"
case "$mode" in
  check)
    exec "$ADB" shell /data/local/tmp/uar \
      --profile /data/local/tmp/uar_profile.json --check
    ;;
  shell)
    exec "$ADB" shell /data/local/tmp/uar \
      --profile /data/local/tmp/uar_profile.json
    ;;
  cmd)
    shift
    [[ $# -gt 0 ]] || { echo "usage: $0 cmd 'command'" >&2; exit 2; }
    exec "$ADB" shell /data/local/tmp/uar \
      --profile /data/local/tmp/uar_profile.json --cmd "$*"
    ;;
  serve)
    port="${2:-14444}"
    exec "$ADB" shell /data/local/tmp/uar \
      --profile /data/local/tmp/uar_profile.json --serve "$port"
    ;;
  late)
    shift
    if [[ $# -gt 0 ]]; then
      exec "$ADB" shell /data/local/tmp/uar \
        --profile /data/local/tmp/uar_profile.json --late-load --cmd "$*"
    fi
    exec "$ADB" shell /data/local/tmp/uar \
      --profile /data/local/tmp/uar_profile.json --late-load
    ;;
  push)
    echo "pushed uar, uar_profile.json and ksyms_raw.txt (if available)"
    ;;
  *)
    echo "usage: $0 {push|check|shell|late [command]|cmd 'command'|serve [port]}" >&2
    exit 2
    ;;
esac
