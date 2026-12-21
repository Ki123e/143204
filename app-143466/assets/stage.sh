#!/system/bin/sh
# 143466 root child -> 143204-style zero-seccomp target stage.
# $1 FinaSU libksud  $2 FinaSU pkg  $3 log  $4 slide  $5 hkd helper  $6 KMI
KU="$1"; PKG="$2"
OUT="$3"; SLIDE="$4"; HK="$5"; KMI="$6"
PATH=/system/bin:/system/xbin:/vendor/bin:/sbin:$PATH
exec >"$OUT" 2>&1

echo "KSUD_STAGE_START"
echo "ID=$(id 2>&1)"
echo "UIDSTATUS=$(grep -E '^(Uid|Gid|Cap(Inh|Prm|Eff|Bnd|Amb)|Seccomp|NoNewPrivs):' /proc/$$/status 2>&1 | tr '\n' ';')"
echo "SELINUX=$(cat /sys/fs/selinux/enforce 2>&1)"

# Best-effort vendor prep, matching the working 143204 stage.
for f in /sys/kernel/bsp_security/kptr_dfd_on /sys/kernel/bsp_security/insko_dfd_on; do
  [ -e "$f" ] && echo 0 > "$f" 2>/dev/null
done
rmmod hooks_defend 2>/dev/null
echo "RMMOD_HD=$?"

# 143204 hkd helper: remove hooks_defend guard notifier/kprobes.
if [ -x "$HK" ]; then
  timeout 30 "$HK" "$SLIDE"
  echo "HKD_RC=$?"
else
  echo "HKD_RC=127"
fi

# 143204 sequence: temporarily disable kprobes while loading.
D=/data/local/tmp/r143466/dbg
mkdir -p "$D" 2>/dev/null
mount -t debugfs -o rw debugfs "$D" 2>/dev/null
if [ ! -e "$D/kprobes/enabled" ]; then D=/sys/kernel/debug; fi
echo 0 > "$D/kprobes/enabled" 2>/dev/null
echo "KPROBE_NOW=$(cat "$D/kprobes/enabled" 2>/dev/null)"

try_load() {
  _ku="$1"; _pkg="$2"
  [ -x "$_ku" ] || { echo "KSUD_SKIP missing $_ku"; return 1; }
  echo "KSUD_TRY pkg=$_pkg ku=$_ku kmi=$KMI"
  "$_ku" late-load --kmi "$KMI" --package-name "$_pkg" --allow-shell
  echo "KSUD_RC=$?"
  i=0
  while [ $i -lt 100 ]; do
    if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
      echo "LKM_LOADED=1"
      return 0
    fi
    sleep 0.2
    i=$((i+1))
  done
  echo "LKM_LOADED=0"
  return 1
}

try_load "$KU" "$PKG"

echo 1 > "$D/kprobes/enabled" 2>/dev/null
echo "KPROBE_ON=$?"
if grep -q '^kernelsu ' /proc/modules 2>/dev/null; then
  echo "LKM_LOADED=1"
  echo "KSUD_STAGE_END"
  exit 0
fi
echo "LKM_LOADED=0"
echo "KSUD_STAGE_END"
exit 1
