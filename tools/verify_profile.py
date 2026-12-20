#!/usr/bin/env python3
"""Static verification of the CVE-2026-143204 profile against target metadata.

Checks the profile's symbol addresses against ksyms.txt and every exploitation
structure offset against the target's embedded BTF.  Run from the repository
root:

    python3 tools/verify_profile.py \
        profiles/g84df9a-6.12.81-cve143204-profile.json \
        device/g84df9a
"""
import json
import re
import struct
import sys
from pathlib import Path

from btf_layout import (BTF, KIND_STRUCT, KIND_UNION, KIND_TYPEDEF,
                        KIND_VOLATILE, KIND_CONST, KIND_RESTRICT,
                        KIND_TYPE_TAG, KIND_ARRAY)

BASE = 0xFFFFFFC080000000


class Layout:
    def __init__(self, btf):
        self.btf = btf

    def struct(self, name):
        hits = self.btf.find(name)
        if not hits:
            raise AssertionError("BTF type %s not found" % name)
        tid, kind, size = hits[0]
        return tid, size

    def flatten(self, tid, prefix="", base=0, out=None):
        if out is None:
            out = {}
        kind, name_off, size, pos, vlen, kflag = self.btf.types[tid]
        if kind not in (KIND_STRUCT, KIND_UNION):
            return out
        for i in range(vlen):
            m_name_off, m_type, m_off = struct.unpack_from(
                "<III", self.btf.data, pos + 12 + 12 * i)
            m_name = self.btf.s(m_name_off)
            if kflag and (m_off & 0xFF000000):
                moff = (m_off & 0xFFFFFF) // 8
            else:
                moff = m_off // 8
            abs_off = base + moff
            if m_name:
                out[prefix + m_name] = abs_off
            else:
                mt = self.btf.resolve(m_type)
                mk = self.btf.kind_of(mt) if mt else 0
                if mk in (KIND_STRUCT, KIND_UNION):
                    self.flatten(mt, prefix, abs_off, out)
        return out

    def fields(self, name):
        tid, size = self.struct(name)
        return size, self.flatten(tid)

    def typedef_fields(self, name):
        """Find a typedef whose target is a struct, then flatten it."""
        target = None
        size = 0
        for tid, (kind, name_off, sz, pos, vlen, kflag) in self.btf.types.items():
            if kind == KIND_TYPEDEF and self.btf.s(name_off) == name:
                t = self.btf.resolve(tid)
                if t and self.btf.kind_of(t) in (KIND_STRUCT, KIND_UNION):
                    target, size = t, self.btf.size_of(t)
                    break
        if target is None:
            raise AssertionError("typedef %s -> struct not found" % name)
        return size, self.flatten(target)


def load_symbols(path):
    syms = {}
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 3:
            try:
                syms[parts[2]] = int(parts[0], 16)
            except ValueError:
                pass
    return syms


def load_config(path):
    cfg = {}
    for line in path.read_text().splitlines():
        if line.startswith("CONFIG_") and "=" in line:
            key, value = line.split("=", 1)
            cfg[key] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            key = line[2:].split(" ", 1)[0]
            cfg[key] = None
    return cfg


def ival(value):
    if isinstance(value, str):
        return int(value, 0)
    return int(value)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    profile_path = Path(sys.argv[1])
    device_dir = Path(sys.argv[2])
    profile = json.loads(profile_path.read_text())
    btf = BTF(str(device_dir / "vmlinux.btf"))
    layout = Layout(btf)
    syms = load_symbols(device_dir / "ksyms.txt")
    cfg = load_config(device_dir / "config")
    failures = []

    def check(name, got, want):
        got = ival(got)
        want = ival(want)
        ok = got == want
        print("%-46s got=%#x want=%#x %s" % (name, got, want,
                                             "OK" if ok else "FAIL"))
        if not ok:
            failures.append(name)

    def check_true(name, cond, detail=""):
        print("%-46s %s %s" % (name, "OK" if cond else "FAIL", detail))
        if not cond:
            failures.append(name)

    # Identity and target config.
    check_true("kernel release in profile",
               profile["release"] ==
               "6.12.81-android16-6-g84df9a467c3b-abogki592481371-4k")
    check_true("CONFIG_ARM64_VA_BITS=39",
               cfg.get("CONFIG_ARM64_VA_BITS") == "39")
    check_true("CONFIG_ARM64_4K_PAGES=y",
               cfg.get("CONFIG_ARM64_4K_PAGES") == "y")
    check_true("CONFIG_RANDOMIZE_BASE=y",
               cfg.get("CONFIG_RANDOMIZE_BASE") == "y")
    check_true("CONFIG_CFI_CLANG=y",
               cfg.get("CONFIG_CFI_CLANG") == "y")
    check_true("CONFIG_KPROBE_EVENTS=y",
               cfg.get("CONFIG_KPROBE_EVENTS") == "y")
    check_true("CONFIG_ANDROID_BINDER_IPC=y",
               cfg.get("CONFIG_ANDROID_BINDER_IPC") == "y")
    check_true("CONFIG_SYSVIPC disabled (msg_msg not used)",
               cfg.get("CONFIG_SYSVIPC") is None)

    # Kernel symbols (link-time VAs).
    for key, symbol in [
        ("sym_anon_pipe_buf_ops", "anon_pipe_buf_ops"),
        ("sym_sock_ofree", "sock_ofree"),
        ("sym_selinux_state", "selinux_state"),
        ("sym_module_notify_list", "module_notify_list"),
        ("sym_tracepoint_sys_exit", "__tracepoint_sys_exit"),
        ("sym_init_task", "init_task"),
    ]:
        check(key, profile[key], syms.get(symbol, 0))
        check_true("symbol exists: " + symbol, symbol in syms)
    check_true("modules == module_notify_list - 0x10",
               "modules" in syms and "module_notify_list" in syms and
               syms["modules"] + 0x10 == syms["module_notify_list"],
               "(late-load module-list fallback)")
    check_true("phle_kobj_delta == 3424 (kobj-0x1068+0x308)",
               ival(profile["phle_kobj_delta"]) == 3424,
               "(late-load hooks_defend gate)")

    # struct cred.
    size, f = layout.fields("cred")
    check("sizeof(struct cred)", size, 184)
    check("cred.uid", f["uid"], profile["cred_uid_off"])
    check("cred.euid", f["euid"], profile["cred_euid_off"])
    check("cred.securebits", f["securebits"], profile["cred_securebits_off"])
    check("cred.cap_effective", f["cap_effective"],
          profile["cred_cap_effective_off"])
    check("cred.cap_bset", f["cap_bset"], profile["cred_cap_bset_off"])

    # SELinux.
    size, f = layout.fields("selinux_state")
    check("selinux_state.enforcing", f["enforcing"],
          profile["selinux_enforcing_off"])
    check_true("SELinux enforcing is byte 0", f["enforcing"] == 0)

    # struct sock / tcp_sock.
    size, f = layout.fields("sock")
    check("sock.sk_omem_alloc", f["sk_omem_alloc"],
          profile["sk_omem_alloc_off"])
    size, f = layout.fields("tcp_sock")
    check("tcp_sock.out_of_order_queue", f["out_of_order_queue"],
          profile["tcp_ooo_queue_off"])

    # tracepoint + module notify.
    size, f = layout.fields("tracepoint")
    check("tracepoint.funcs", f["funcs"], profile["tracepoint_funcs_off"])

    # IPv6 txoptions (reclaim object header).
    size, f = layout.fields("ipv6_txoptions")
    check("sizeof(struct ipv6_txoptions)", size, profile["txopt_size"])

    # sk_buff and fclone geometry.
    size, f = layout.fields("sk_buff")
    check("sizeof(struct sk_buff)", size, 248)
    check("skb.sk", f["sk"], profile["skb_sk_off"])
    check("skb.destructor", f["destructor"], profile["skb_destructor_off"])
    check("skb.cloned/fclone byte", f["__cloned_offset"],
          profile["skb_fclone_byte_off"])
    check("skb.truesize", f["truesize"], profile["skb_truesize_off"])
    check("skb.users", f["users"], profile["skb_users_off"])
    check("skb.head", f["head"], 216)

    size, f = layout.fields("sk_buff_fclones")
    check("sizeof(struct sk_buff_fclones)", size, 504)
    check("fclones.skb2", f["skb2"], profile["fclones_skb2_off"])
    check("fclones.fclone_ref", f["fclone_ref"], profile["fclones_ref_off"])

    # binder_proc (cred leak).
    size, f = layout.fields("binder_proc")
    check("sizeof(struct binder_proc)", size, 648)
    check("binder_proc.pid", f["pid"], profile["binder_pid_off"])
    check("binder_proc.cred", f["cred"], profile["binder_cred_off"])
    check("binder_proc.freeze_wait", f["freeze_wait"], 120)
    check("binder_proc.freeze_wait.head (self offset)", f["freeze_wait"] + 8,
          profile["binder_self_off"])

    # App-context seccomp bypass: current task list and seccomp state.
    size, f = layout.fields("task_struct")
    check("task_struct.tasks", f["tasks"], profile["task_tasks_off"])
    check("task_struct.pid", f["pid"], profile["task_pid_off"])
    check("task_struct.cred", f["cred"], profile["task_cred_off"])
    check("task_struct.seccomp", f["seccomp"], profile["task_seccomp_off"])
    size, f = layout.fields("thread_info")
    check("thread_info.flags", f["flags"], profile["task_flags_off"])
    size, f = layout.fields("seccomp")
    check("seccomp.mode", f["mode"], 0)
    check_true("TIF_SECCOMP == 11",
               ival(profile["tif_seccomp_bit"]) == 11,
               "(arch/arm64/include/asm/thread_info.h)")

    # pipe_buffer.
    size, f = layout.fields("pipe_buffer")
    check("sizeof(struct pipe_buffer)", size, profile["pipe_buffer_size"])
    check("pipe_buffer.ops", f["ops"], profile["pipe_buffer_ops_off"])

    # Vulnerable layout: fix 8cc3aef0cb19 adds u8 unhashed_state to
    # inet_connection_sock.  Its absence proves this build is pre-fix.
    size, f = layout.fields("inet_connection_sock")
    check_true("inet_connection_sock.unhashed_state absent",
               "unhashed_state" not in f,
               "(8cc3aef0cb19 not merged)")

    # KASLR geometry for arm64 VA_BITS=39 / 4 KiB pages.
    check_true("slide_align=2MiB", ival(profile["slide_align"]) == 0x200000)
    check_true("slide window matches VA_BITS=39 GKI layout",
               ival(profile["slide_min"]) == 0xF8FE00000 and
               ival(profile["slide_max"]) == 0x2EAFA00000)

    if failures:
        print("\nPROFILE_VERIFY FAIL: %d check(s)" % len(failures))
        return 1
    print("\nPROFILE_VERIFY OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
