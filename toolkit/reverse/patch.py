#!/usr/bin/env python3
"""Patch de binaire : par offset fichier ou par motif hexadécimal.

    python patch.py bin --find "74 0a" --replace "75 0a"          # 1ère occurrence de JZ -> JNZ
    python patch.py bin --find "74 0a" --replace "90 90" --all    # NOP partout
    python patch.py bin --offset 0x1234 --replace "eb"            # JZ court -> JMP court
    python patch.py bin --vaddr 0x401234 --replace "90 90"        # adresse virtuelle ELF/PE -> offset auto

Écrit TOUJOURS dans bin.patched (l'original est conservé). Puis `chmod +x bin.patched`.

Opcodes x86 à connaître par cœur :
  74 xx  JZ/JE  court      75 xx  JNZ/JNE court     EB xx  JMP court    90  NOP
  0F 84 xx xx xx xx  JZ/JE  near   ->  0F 85 ... (JNZ)  ou  90 E9 ... (NOP + JMP near)
  C3 RET    31 C0 XOR EAX,EAX (eax=0)    B8 01 00 00 00 MOV EAX,1
  « return 1 » au début d'une fonction :  B8 01 00 00 00 C3
"""
from __future__ import annotations

import argparse
import struct


def vaddr_to_offset(data: bytes, va: int) -> int:
    if data[:4] == b"\x7fELF":
        is64 = data[4] == 2
        if is64:
            phoff, = struct.unpack_from("<Q", data, 0x20)
            phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
        else:
            phoff, = struct.unpack_from("<I", data, 0x1C)
            phentsize, phnum = struct.unpack_from("<HH", data, 0x2A)
        for i in range(phnum):
            o = phoff + i * phentsize
            if is64:
                ptype, _, off, vaddr, _, filesz = struct.unpack_from("<IIQQQQ", data, o)
            else:
                ptype, off, vaddr, _, filesz = struct.unpack_from("<IIIII", data, o)
            if ptype == 1 and vaddr <= va < vaddr + filesz:
                return va - vaddr + off
        # PIE chargé dans Ghidra à 0x100000 : on retente sans la base
        if va >= 0x100000:
            return vaddr_to_offset(data, va - 0x100000)
    elif data[:2] == b"MZ":
        pe, = struct.unpack_from("<I", data, 0x3C)
        nsec, = struct.unpack_from("<H", data, pe + 6)
        optsz, = struct.unpack_from("<H", data, pe + 20)
        magic, = struct.unpack_from("<H", data, pe + 24)
        base = struct.unpack_from("<Q" if magic == 0x20B else "<I", data, pe + 24 + (24 if magic == 0x20B else 28))[0]
        sec = pe + 24 + optsz
        rva = va - base
        for i in range(nsec):
            vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", data, sec + i * 40 + 8)
            if vaddr <= rva < vaddr + max(vsize, rawsize):
                return rva - vaddr + rawptr
    raise ValueError("adresse virtuelle introuvable dans les segments")


def hx(s: str) -> bytes:
    return bytes.fromhex(s.replace(" ", "").replace("\\x", ""))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--find")
    ap.add_argument("--offset", type=lambda x: int(x, 0))
    ap.add_argument("--vaddr", type=lambda x: int(x, 0))
    ap.add_argument("--replace", required=True)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("-o", "--out")
    a = ap.parse_args()
    data = bytearray(open(a.file, "rb").read())
    rep = hx(a.replace)
    offsets = []
    if a.find:
        pat = hx(a.find)
        i = data.find(pat)
        while i != -1:
            offsets.append(i)
            if not a.all:
                break
            i = data.find(pat, i + 1)
        if not offsets:
            raise SystemExit("motif introuvable")
        if not a.all and data.count(pat) > 1:
            print(f"[!] motif présent {data.count(pat)} fois : seule la 1ère occurrence est patchée "
                  "(allonge le motif pour cibler la bonne)")
    elif a.offset is not None:
        offsets = [a.offset]
    elif a.vaddr is not None:
        offsets = [vaddr_to_offset(bytes(data), a.vaddr)]
    else:
        ap.error("--find, --offset ou --vaddr requis")
    for o in offsets:
        print(f"[+] 0x{o:x} : {bytes(data[o:o + len(rep)]).hex(' ')} -> {rep.hex(' ')}")
        data[o:o + len(rep)] = rep
    out = a.out or a.file + ".patched"
    open(out, "wb").write(data)
    print(f"[+] écrit : {out}   (chmod +x {out})")


if __name__ == "__main__":
    main()
