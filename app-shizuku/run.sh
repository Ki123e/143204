#!/system/bin/sh
cd /data/local/tmp/uar143204 || exit 1
exec ./uar --profile uar_profile.json --late-load --cmd 'id; grep "^kernelsu " /proc/modules' 2>&1
