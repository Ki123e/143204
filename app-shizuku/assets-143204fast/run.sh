#!/system/bin/sh
cd /data/local/tmp/uar204fast || exit 1
export UAR_PROFILE=./uar204_pd2505_61281.profile
export UAR_MANAGER="${MGR:-}"
export UAR_FORCE_CPUS=7,6,5,0
export UAR_KMI=android16-6.12
exec ./uar204_fast
