#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Burst A Fever - Datas.sac / Datas.sai tool (no extra modules needed)

  python baf_datas_tool.py list        [Datas]
  python baf_datas_tool.py extract-text [Datas] [out_folder]
  python baf_datas_tool.py extract     [Datas] [out_folder] [filter]
  python baf_datas_tool.py repack      [Datas] [mod_folder]

"Datas" is the archive name without extension (default: Datas, i.e. the
Datas.sai / Datas.sac next to this script).

extract-text  copies every .XML / .INI / .TXT / .LST file out to
              out_folder (default: Datas_text), keeping the folder layout.
repack        puts every file found in mod_folder (default: Datas_mod)
              back into the archive. Files are appended to Datas.sac and
              Datas.sai is rewritten to point at them; nothing else moves.
              Datas.sai / Datas.sac are backed up once as *.orig first.

Archive format from Arrowgene.Baf (sebastian-heinz, MIT).
"""

import os
import shutil
import struct
import sys

PASSWORD = bytes([0x61, 0xF9, 0x53, 0x7C])
TEXT_EXT = (".xml", ".ini", ".txt", ".lst")


def _crypt(data, decrypt):
    k = int.from_bytes(PASSWORD, "little")
    out = bytearray(len(data))
    for i, b in enumerate(data):
        k = (k * 0x3D09) & 0xFFFFFFFF
        t = (k >> 16) & 0xFF
        out[i] = (b - t) & 0xFF if decrypt else (b + t) & 0xFF
    return bytes(out)


class Archive:
    def __init__(self, base):
        self.base = base
        self.sai = base + ".sai"
        self.sac = base + ".sac"
        d = open(self.sai, "rb").read()
        if d[:4] != b"SDO\0":
            raise SystemExit("%s is not a Burst A Fever archive index" % self.sai)
        n, name_size, self.unk = struct.unpack_from("<iii", d, 4)
        self.attrs = bytearray(_crypt(d[16:16 + n * 16], True))
        self.names = _crypt(d[16 + n * 16:16 + n * 16 + name_size], True)
        self.entries = []
        for i in range(n):
            fid, size, off, noff = struct.unpack_from("<iiii", self.attrs, i * 16)
            raw = self.names[noff:self.names.index(b"\0", noff)]
            self.entries.append({"i": i, "id": fid, "size": size, "off": off,
                                 "path": raw.decode("gbk", "replace")})

    def read(self, f, e):
        f.seek(e["off"])
        return f.read(e["size"])

    def save_index(self):
        out = bytearray(b"SDO\0")
        out += struct.pack("<iii", len(self.entries), len(self.names), self.unk)
        out += _crypt(bytes(self.attrs), False)
        out += _crypt(self.names, False)
        open(self.sai, "wb").write(out)


def local_path(root, archive_path):
    return os.path.join(root, *archive_path.split("\\"))


def cmd_list(a):
    for e in a.entries:
        print("%10d  %s" % (e["size"], e["path"]))
    print("%d files" % len(a.entries))


def cmd_extract(a, out, pred):
    n = 0
    with open(a.sac, "rb") as f:
        for e in a.entries:
            if not pred(e["path"]):
                continue
            p = local_path(out, e["path"])
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            with open(p, "wb") as o:
                o.write(a.read(f, e))
            n += 1
    print("Extracted %d files to %s" % (n, os.path.abspath(out)))


def cmd_repack(a, mod):
    if not os.path.isdir(mod):
        raise SystemExit("Folder not found: %s" % mod)
    by_path = {e["path"].lower(): e for e in a.entries}
    todo = []
    for root, _, files in os.walk(mod):
        for fn in files:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, mod).replace(os.sep, "\\")
            e = by_path.get(rel.lower())
            if e is None:
                print("  skip (not in archive): %s" % rel)
                continue
            todo.append((e, full))
    if not todo:
        raise SystemExit("Nothing to repack.")

    for ext in (".sai", ".sac"):
        src = a.base + ext
        if not os.path.exists(src + ".orig"):
            print("Backing up %s -> %s.orig" % (src, src))
            shutil.copy2(src, src + ".orig")

    with open(a.sac, "r+b") as f:
        f.seek(0, 2)
        for e, full in todo:
            data = open(full, "rb").read()
            off = f.tell()
            if off + len(data) > 0x7FFFFFFF:
                raise SystemExit("Archive would exceed 2 GB")
            f.write(data)
            struct.pack_into("<ii", a.attrs, e["i"] * 16 + 4, len(data), off)
            print("  %s (%d bytes)" % (e["path"], len(data)))
    a.save_index()
    print("Repacked %d files. Restore with the .orig backups if needed." % len(todo))


def main():
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    args = sys.argv[1:]
    if not args:
        print(__doc__)
        return
    cmd = args[0]
    base = args[1] if len(args) > 1 else os.path.join(here, "Datas")
    if base.lower().endswith((".sai", ".sac")):
        base = base[:-4]
    a = Archive(base)
    if cmd == "list":
        cmd_list(a)
    elif cmd == "extract-text":
        out = args[2] if len(args) > 2 else os.path.join(here, "Datas_text")
        cmd_extract(a, out, lambda p: p.lower().endswith(TEXT_EXT))
    elif cmd == "extract":
        out = args[2] if len(args) > 2 else os.path.join(here, "Datas_all")
        flt = args[3].lower() if len(args) > 3 else ""
        cmd_extract(a, out, lambda p: flt in p.lower())
    elif cmd == "repack":
        mod = args[2] if len(args) > 2 else os.path.join(here, "Datas_mod")
        cmd_repack(a, mod)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
