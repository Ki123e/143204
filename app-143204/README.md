# 143204 App (Shizuku)

CVE-2026-143204 shell-domain one-click root app (uses Shizuku, uid 2000).

- assets/uar              : uar binary (b7778405…, sha256 in repo README)
- assets/uar_profile.json : 6.12.81 g84df9a profile (verified=1)
- assets/ksyms_raw.txt    : link-time kallsyms (133770 entries)
- build.sh                : aapt2 + javac + d8 + apksigner build
  (uses qemu-x86_64-static + build-tools aapt2 for android-37 jar)

Run: Shizuku 授权 → 部署到 /data/local/tmp/r143204 →
     ./uar --profile uar_profile.json --late-load --cmd 'id; grep "^kernelsu " /proc/modules'
