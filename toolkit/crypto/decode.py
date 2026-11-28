#!/usr/bin/env python3
"""Décodeur « magique » récursif (mini CyberChef hors-ligne).

    python decode.py "Q09OR097...=="            # chaîne
    python decode.py -f mystere.txt             # fichier
    python decode.py -f mystere.txt --depth 8   # plus de couches

Essaie en profondeur : base64/32/16/85/58, hex, binaire, décimal, octal, URL, ROT13/ROT47,
César, Atbash, inversion, zlib/gzip, morse. S'arrête dès qu'un CONGO{...} apparaît.
Chaque chemin trouvé est affiché : c'est exactement ce que tu mettras dans le write-up.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import os
import re
import sys
import urllib.parse
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import find_flags, printable_ratio  # noqa: E402
from crypto.classical import atbash, caesar  # noqa: E402

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
MORSE = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G",
    "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N",
    "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U",
    "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z", "-----": "0",
    ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6",
    "--...": "7", "---..": "8", "----.": "9", "..--.-": "_", "-.--.": "{", "-.--.-": "}",
}


def _s(b: bytes) -> str:
    return b.decode("latin-1")


def d_b64(b):
    s = re.sub(rb"\s", b"", b)
    if not re.fullmatch(rb"[A-Za-z0-9+/=_-]+", s) or len(s) < 4:
        return None
    s = s.replace(b"-", b"+").replace(b"_", b"/")
    return base64.b64decode(s + b"=" * (-len(s) % 4))


def d_b32(b):
    s = re.sub(rb"\s", b"", b).upper()
    if not re.fullmatch(rb"[A-Z2-7=]+", s) or len(s) < 8:
        return None
    return base64.b32decode(s + b"=" * (-len(s) % 8))


def d_hex(b):
    s = re.sub(rb"\s|0x|\\x|:", b"", b)
    if not re.fullmatch(rb"[0-9a-fA-F]+", s) or len(s) % 2:
        return None
    return binascii.unhexlify(s)


def d_b85(b):
    try:
        return base64.b85decode(b.strip())
    except Exception:
        return base64.a85decode(b.strip())


def d_b58(b):
    s = _s(b.strip())
    if not s or any(c not in B58 for c in s):
        return None
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    out = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + out


def d_bin(b):
    s = re.sub(rb"\s", b"", b)
    if not re.fullmatch(rb"[01]+", s) or len(s) % 8:
        return None
    return int(s, 2).to_bytes(len(s) // 8, "big")


def d_dec(b):
    parts = re.split(rb"[\s,]+", b.strip())
    if len(parts) < 2 or not all(p.isdigit() and int(p) < 256 for p in parts):
        return None
    return bytes(int(p) for p in parts)


def d_oct(b):
    parts = re.split(rb"[\s,\\]+", b.strip())
    parts = [p for p in parts if p]
    if len(parts) < 2 or not all(re.fullmatch(rb"[0-7]{1,3}", p) for p in parts):
        return None
    return bytes(int(p, 8) for p in parts)


def d_url(b):
    return urllib.parse.unquote_to_bytes(b) if b"%" in b else None


def d_morse(b):
    s = _s(b.strip())
    if not re.fullmatch(r"[.\-/ \s]+", s):
        return None
    words = re.split(r"\s*/\s*|\s{3,}", s)
    return " ".join("".join(MORSE.get(c, "?") for c in w.split()) for w in words).encode()


def d_zlib(b):
    for f in (zlib.decompress, gzip.decompress, lambda x: zlib.decompress(x, -15)):
        try:
            return f(b)
        except Exception:
            pass
    return None


def d_rot13(b):
    return caesar(_s(b), 13).encode("latin-1")


def d_rot47(b):
    return bytes(33 + (c - 33 + 47) % 94 if 33 <= c <= 126 else c for c in b)


def d_atbash(b):
    return atbash(_s(b)).encode("latin-1")


def d_rev(b):
    return b[::-1]


def d_int(b):
    """Grand entier décimal -> octets (fréquent après un RSA)."""
    s = b.strip()
    if not s.isdigit() or len(s) < 10:
        return None
    n = int(s)
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


DECODERS = {
    "base64": d_b64, "base32": d_b32, "hex": d_hex, "base85": d_b85, "base58": d_b58,
    "binary": d_bin, "decimal": d_dec, "octal": d_oct, "url": d_url, "morse": d_morse,
    "zlib/gzip": d_zlib, "int->bytes": d_int, "rot13": d_rot13, "rot47": d_rot47,
    "atbash": d_atbash, "reverse": d_rev,
}
# transformations « bijectives » qui ne doivent pas s'enchaîner entre elles (évite les boucles)
CHEAP = {"rot13", "rot47", "atbash", "reverse"}


def search(data: bytes, depth: int, path=(), seen=None, results=None):
    seen = set() if seen is None else seen
    results = [] if results is None else results
    if data in seen or len(data) == 0:
        return results
    seen.add(data)
    flags = find_flags(data)
    if flags:
        results.append((path, flags, data))
        return results
    if depth == 0:
        return results
    for name, fn in DECODERS.items():
        if name in CHEAP and path and path[-1] in CHEAP:
            continue
        try:
            out = fn(data)
        except Exception:
            continue
        if not out or out == data:
            continue
        # on ne continue que si le résultat reste « raisonnable »
        if printable_ratio(out) < 0.85 and name not in ("zlib/gzip", "base64", "hex"):
            continue
        search(out, depth - 1, path + (name,), seen, results)
    # César sur toutes les rotations (en dernier recours, 1 seul niveau)
    if depth >= 1 and printable_ratio(data) > 0.95 and not (path and path[-1].startswith("caesar")):
        for k in range(1, 26):
            out = caesar(_s(data), k).encode("latin-1")
            if find_flags(out):
                results.append((path + (f"caesar(+{k})",), find_flags(out), out))
    return results


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data", nargs="?")
    ap.add_argument("-f", "--file")
    ap.add_argument("--depth", type=int, default=6)
    a = ap.parse_args()
    data = open(a.file, "rb").read().strip() if a.file else a.data.encode()
    res = search(data, a.depth)
    if not res:
        print("[-] Aucun flag trouvé. Essaie CyberChef (Magic, profondeur 5+) ou augmente --depth.")
    for path, flags, out in res:
        print(f"[+] {' -> '.join(path) or '(brut)'}  =>  {', '.join(flags)}")


if __name__ == "__main__":
    main()
