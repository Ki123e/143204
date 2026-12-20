#!/system/bin/sh
cd /data/local/tmp/chain99490 || exit 1
export CHAIN_SELINUX=0xffffffc08290e6c8
export CHAIN_VR=0xffffffc08281cbe8
export CHAIN_NHLE=0xffffffc082708018
if [ -n "${MGR:-}" ]; then
  export CHAIN_MANAGER="$MGR"
fi
exec ./p3pd2505 run
