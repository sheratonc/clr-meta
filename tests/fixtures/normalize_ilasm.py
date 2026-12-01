#!/usr/bin/env python3
"""Makes ilasm output reproducible, the way Roslyn's /deterministic does.

ilasm (from .NET Framework 4.x) has no deterministic mode: every build gets
the current time in the PE header and a random module version id (MVID).
This sets the TimeDateStamp to 0 and the MVID to the first 16 bytes of the
SHA-256 of the file with both fields zeroed, so the same source always
gives the same bytes.

    python normalize_ilasm.py edge.dll
"""

import hashlib
import struct
import sys


def u16(d, o):
    return struct.unpack_from("<H", d, o)[0]


def u32(d, o):
    return struct.unpack_from("<I", d, o)[0]


def rva_to_offset(d, rva):
    lfanew = u32(d, 0x3C)
    sections = u16(d, lfanew + 6)
    opt_size = u16(d, lfanew + 20)
    first = lfanew + 24 + opt_size
    for i in range(sections):
        s = first + 40 * i
        vsize, va, raw_size, raw = u32(d, s + 8), u32(d, s + 12), u32(d, s + 16), u32(d, s + 20)
        if va <= rva < va + max(vsize, raw_size):
            return raw + rva - va
    raise SystemExit(f"RVA {rva:#x} is not in any section")


def main(path):
    d = bytearray(open(path, "rb").read())
    lfanew = u32(d, 0x3C)
    struct.pack_into("<I", d, lfanew + 8, 0)  # TimeDateStamp

    magic = u16(d, lfanew + 24)
    dirs = lfanew + 24 + (112 if magic == 0x20B else 96)
    cli = rva_to_offset(d, u32(d, dirs + 14 * 8))
    md = rva_to_offset(d, u32(d, cli + 8))
    version_len = u32(d, md + 12)
    at = md + 16 + version_len + 2
    count = u16(d, at)
    at += 2
    guid_heap = None
    for _ in range(count):
        offset, _size = u32(d, at), u32(d, at + 4)
        end = d.index(0, at + 8)
        name = d[at + 8:end].decode()
        if name == "#GUID":
            if _size != 16:
                raise SystemExit(f"#GUID holds {_size // 16} GUIDs; expected only the MVID")
            guid_heap = md + offset
        at = at + 8 + ((end - (at + 8) + 4) & ~3)
    if guid_heap is None:
        raise SystemExit("no #GUID heap")
    # The only #GUID entry is Module.Mvid.
    d[guid_heap:guid_heap + 16] = bytes(16)
    mvid = hashlib.sha256(d).digest()[:16]
    d[guid_heap:guid_heap + 16] = mvid
    open(path, "wb").write(d)


if __name__ == "__main__":
    main(sys.argv[1])
