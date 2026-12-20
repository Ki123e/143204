#!/system/bin/sh
cd /data/local/tmp/chain99490 || exit 1
export CHAIN_SELINUX=0xffffffc08290e6c8
export CHAIN_VR=0xffffffc08281cbe8
export CHAIN_NHLE=0xffffffc082708018
# 6.12.81 UHID hid_allocate_device runs in a kworker, so the adapted
# 99490 leak scans all CPUs; give S1/S2/S3 more than the original 1s budget.
export CHAIN_SESSION_S="${CHAIN_SESSION_S:-10}"
export CHAIN_SESSION_S3="${CHAIN_SESSION_S3:-30}"
if [ -n "${MGR:-}" ]; then
  export CHAIN_MANAGER="$MGR"
fi
exec ./p3pd2505 run
