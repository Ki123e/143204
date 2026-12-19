#!/usr/bin/env python3
"""Print struct/union layouts from a raw BTF blob.

usage: btf_layout.py <vmlinux.btf> [--depth N] <type-or-struct-name> [...]
Anonymous struct/union members are expanded inline.
"""
import struct
import sys

MASK_KIND = 0x1F
KIND_INT, KIND_PTR, KIND_ARRAY, KIND_STRUCT, KIND_UNION, KIND_ENUM, \
    KIND_FWD, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT, \
    KIND_FUNC, KIND_FUNC_PROTO, KIND_VAR, KIND_DATASEC, KIND_FLOAT, \
    KIND_DECL_TAG, KIND_TYPE_TAG, KIND_ENUM64 = range(1, 20)

KIND_NAMES = {0: "void", 1: "int", 2: "ptr", 3: "array", 4: "struct",
              5: "union", 6: "enum", 7: "fwd", 8: "typedef", 9: "volatile",
              10: "const", 11: "restrict", 12: "func", 13: "func_proto",
              14: "var", 15: "datasec", 16: "float", 17: "decl_tag",
              18: "type_tag", 19: "enum64"}


class BTF:
    def __init__(self, path):
        data = open(path, "rb").read()
        magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = \
            struct.unpack_from("<HBBIIIII", data, 0)
        assert magic == 0xEB9F and ver == 1, "bad BTF header"
        self.data = data
        self.tbase = hdr_len + type_off
        self.sbase = hdr_len + str_off
        self.types = {}
        pos = self.tbase
        end = self.tbase + type_len
        tid = 1
        while pos < end:
            name_off, info, size = struct.unpack_from("<III", data, pos)
            vlen = info & 0xFFFF
            kind = (info >> 24) & MASK_KIND
            kflag = (info >> 31) & 1
            self.types[tid] = (kind, name_off, size, pos, vlen, kflag)
            extra = self._extra_size(kind, vlen, pos, size)
            pos += 12 + extra
            tid += 1

    def _extra_size(self, kind, vlen, pos, size):
        if kind in (KIND_INT,):
            return 4
        if kind in (KIND_PTR, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST,
                    KIND_RESTRICT, KIND_FUNC, KIND_FLOAT, KIND_FWD):
            return 0
        if kind == KIND_ARRAY:
            return 12
        if kind in (KIND_STRUCT, KIND_UNION):
            return 12 * vlen
        if kind == KIND_ENUM:
            return 8 * vlen
        if kind == KIND_ENUM64:
            return 12 * vlen
        if kind == KIND_FUNC_PROTO:
            return 8 * vlen
        if kind == KIND_VAR:
            return 4
        if kind == KIND_DATASEC:
            return 12 * vlen
        if kind == KIND_DECL_TAG:
            return 4
        if kind == KIND_TYPE_TAG:
            return 0
        return 0

    def s(self, off):
        e = self.data.index(b"\0", self.sbase + off)
        return self.data[self.sbase + off:e].decode("utf-8", "replace")

    def kind_of(self, tid):
        return self.types[tid][0]

    def name_of(self, tid):
        return self.s(tid and self.types[tid][1])

    def resolve(self, tid):
        while tid and self.types[tid][0] in (
                KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT,
                KIND_TYPE_TAG):
            tid = self.types[tid][2]
        return tid

    def size_of(self, tid, seen=None):
        tid = self.resolve(tid)
        if not tid:
            return 0
        kind, _name, size, pos, vlen, kflag = self.types[tid]
        if kind in (KIND_INT, KIND_STRUCT, KIND_UNION, KIND_ENUM, KIND_FLOAT):
            return size
        if kind == KIND_PTR:
            return 8
        if kind == KIND_ARRAY:
            elem, _idx, n = struct.unpack_from("<III", self.data, pos + 12)
            return n * self.size_of(elem)
        if kind == KIND_ENUM64:
            return size
        return size

    def type_name(self, tid, depth=0):
        if tid == 0:
            return "void"
        if depth > 12:
            return "?"
        kind, name_off, size, pos, vlen, kflag = self.types[tid]
        name = self.s(name_off)
        if kind == KIND_PTR:
            return self.type_name(size, depth + 1) + " *"
        if kind == KIND_ARRAY:
            elem, _idx, n = struct.unpack_from("<III", self.data, pos + 12)
            return "%s[%d]" % (self.type_name(elem, depth + 1), n)
        if kind in (KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT):
            return name or self.type_name(size, depth + 1)
        if kind in (KIND_STRUCT, KIND_UNION, KIND_ENUM, KIND_FWD):
            tag = KIND_NAMES[kind]
            return (tag + " " + name).strip()
        if kind in (KIND_INT, KIND_FLOAT):
            return name or KIND_NAMES[kind]
        if kind == KIND_FUNC_PROTO:
            ret = self.type_name(size, depth + 1)
            args = []
            for i in range(vlen):
                _n, at, _b = struct.unpack_from(
                    "<III", self.data, pos + 12 + 8 * i)
                args.append(self.type_name(at, depth + 1))
            return "%s (%s)" % (ret, ", ".join(args))
        if kind == KIND_TYPE_TAG:
            return self.type_name(size, depth + 1)
        return name or KIND_NAMES.get(kind, "k%d" % kind)

    def find(self, name):
        hits = []
        for tid, (kind, name_off, size, pos, vlen, kflag) in self.types.items():
            if kind in (KIND_STRUCT, KIND_UNION) and self.s(name_off) == name:
                hits.append((tid, kind, size))
        return hits

    def dump(self, tid, indent=0, max_depth=2, prefix="", bitoff=0,
             seen=None, name_override=None):
        if seen is None:
            seen = set()
        root = indent == 0
        tid = self.resolve(tid)
        if not tid or tid not in self.types:
            print(" " * indent + prefix + (name_override or "?") + " : void")
            return
        kind, name_off, size, pos, vlen, kflag = self.types[tid]
        name = self.s(name_off)
        if kind not in (KIND_STRUCT, KIND_UNION):
            print(" " * (indent + 2) +
                  "%s%-30s : %s" % (prefix, name_override or "",
                                    self.type_name(tid)))
            return
        if tid in seen or max_depth < 0:
            print(" " * (indent + 2) +
                  "%s%-30s : %s (size 0x%x)" % (prefix, name_override or "",
                                               "(anon)" if not name else name,
                                               size))
            return
        seen = seen | {tid}
        tag = "struct" if kind == KIND_STRUCT else "union"
        label = name_override if name_override else name
        if root:
            print("%s %s size=0x%x tid=%d" % (tag, name, size, tid))
        else:
            print(" " * (indent + 2) +
                  "%s%-30s : %s %s size=0x%x" % (
                      prefix, label or "(anon)", tag,
                      "" if name else "(anon)", size))
        for i in range(vlen):
            m_name_off, m_type, m_off = struct.unpack_from(
                "<III", self.data, pos + 12 + 12 * i)
            m_name = self.s(m_name_off)
            # bitfield size+offset are packed in m_off
            if kflag and (m_off & 0xff000000):
                bits = (m_off >> 24) & 0xff
                off_bits = m_off & 0xffffff
                moff = off_bits // 8
                note = " bits=%d" % bits
            else:
                moff = m_off // 8
                note = ""
            mt = self.resolve(m_type)
            mk = self.kind_of(mt) if mt else 0
            if mk in (KIND_STRUCT, KIND_UNION) and not m_name:
                self.dump(mt, indent + 2, max_depth - 1, "", bitoff,
                          seen)
            else:
                print(" " * (indent + 4) +
                      "+0x%03x %-30s : %s%s" % (
                          moff, m_name or "(anon)", self.type_name(m_type),
                          note))


def main():
    args = sys.argv[1:]
    max_depth = 1
    while args and args[0] == "--depth":
        max_depth = int(args[1])
        args = args[2:]
    btf = BTF(args[0])
    for name in args[1:]:
        hits = btf.find(name)
        if not hits:
            print("== %s: not found" % name)
            continue
        for tid, kind, size in hits:
            print("== %s ==" % name)
            btf.dump(tid, 0, max_depth)


if __name__ == "__main__":
    main()
