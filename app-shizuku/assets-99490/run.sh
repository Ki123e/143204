#!/system/bin/sh
cd /data/local/tmp/chain99490 || exit 1

MG="${MGR:-}"
if [ -z "$MG" ]; then
  MG=$(cat /data/local/tmp/ksud_pkg 2>/dev/null)
fi

# Pre-extract the manager's KMI module once, as NagasakiUltra does.  The
# fast 99490 path then uses CHAIN_INPROC_RESTORE/S23 with NO_EXTRACT=1.
if [ -n "$MG" ]; then
  A=$(pm path "$MG" 2>/dev/null | head -1 | cut -d: -f2)
  D=$(dirname "$A")/lib/arm64
  S=""
  for f in "$D"/*.so; do
    [ -f "$f" ] || continue
    if grep -aq uapi "$f" 2>/dev/null; then S="$f"; break; fi
  done
  [ -z "$S" ] && [ -f "$D/libksud.so" ] && S="$D/libksud.so"
  if [ -n "$S" ]; then
    echo "$S" > /data/local/tmp/ksud_path
    echo "$MG" > /data/local/tmp/ksud_pkg
    rm -f /data/local/tmp/ksu.ko
    "$S" debug extract-binary android16-6.12_kernelsu.ko /data/local/tmp/ksu.ko >/dev/null 2>&1
  fi
fi
NOEXT=0
[ -s /data/local/tmp/ksu.ko ] && NOEXT=1

export CHAIN_MANAGER="$MG"
export CHAIN_MERGE_S23=1
export CHAIN_INPROC_RESTORE=1
export CHAIN_SKIP_S4=1
export CHAIN_SESSION_S=8
export CHAIN_NO_EXTRACT="$NOEXT"
export P3_DENSE_MS=300
exec timeout 90 ./p3pd2505 run
