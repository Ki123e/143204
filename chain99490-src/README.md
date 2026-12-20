# CVE-2026-99490 port for 6.12.81 g84df9a

This is a target adaptation of Yunnijian's PD2505 (6.12.58 gdf8d34)
CVE-2026-99490 framework.  `src/profile.rs` addresses/call sites are updated
from the target `vmlinux`/BTF/kallsyms; `work/ksyms_raw.txt` is the target
symbol snapshot.  The trace scanner reads all CPUs because UHID device add
runs in a kworker on 6.12.81 (the original CPU0/self-pid scan saw no HID
allocations).

Build (static glibc aarch64, runs on Android shell):

```sh
RUSTFLAGS='-C target-feature=+crt-static' cargo build --release
# output target/release/p3pd2505
```

Runtime validation performed on the target before integration:
`check` OK, `slide` OK (HID call-site slide 0x1384800000 observed), `work`
OK (Wacom shared->pen mode-change reaches the pen).  The destructive
race/late-load stage is experimental and must only be run on a clean boot.
