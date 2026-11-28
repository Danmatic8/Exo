#!/usr/bin/env python3
"""ECDSA / DSA : nonce réutilisé ou connu -> clé privée.

    python ecdsa_nonce.py --curve secp256k1 --r R --s1 S1 --z1 Z1 --s2 S2 --z2 Z2
    python ecdsa_nonce.py --order N ...                 # ordre explicite (DSA : q)
    python ecdsa_nonce.py --curve P-256 --r R --s1 S1 --z1 Z1 --k K   # nonce connu

z = hash du message, en entier (tronqué à la taille de l'ordre : leftmost bits).
Formules (à démontrer dans le write-up) :
    s = k^-1 (z + r d)  mod n
    même k  => s1 - s2 = k^-1 (z1 - z2)  => k = (z1 - z2) / (s1 - s2)
             d = (s1 k - z1) / r
Variantes à connaître : nonces liés (k2 = a k1 + b) -> même algèbre ;
nonces biaisés / partiellement connus -> Hidden Number Problem -> réseau (LLL) dans Sage.
"""
from __future__ import annotations

import argparse
import hashlib

ORDERS = {
    "secp256k1": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    "P-256": 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    "P-384": 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973,
    "P-521": 0x01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E91386409,
    "P-192": 0xFFFFFFFFFFFFFFFFFFFFFFFF99DEF836146BC9B1B4D22831,
}


def hash_to_int(msg: bytes, n: int, algo: str = "sha256") -> int:
    h = int.from_bytes(hashlib.new(algo, msg).digest(), "big")
    hb = hashlib.new(algo).digest_size * 8
    nb = n.bit_length()
    return h >> (hb - nb) if hb > nb else h


def recover_k(r, s1, z1, s2, z2, n):
    return (z1 - z2) * pow(s1 - s2, -1, n) % n


def recover_d(r, s, z, k, n):
    return (s * k - z) * pow(r, -1, n) % n


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--curve", choices=ORDERS)
    ap.add_argument("--order", type=lambda x: int(x, 0))
    i = lambda x: int(x, 0)  # noqa: E731
    ap.add_argument("--r", type=i, required=True)
    ap.add_argument("--s1", type=i, required=True)
    ap.add_argument("--z1", type=i)
    ap.add_argument("--m1", help="message 1 (texte) si z1 inconnu")
    ap.add_argument("--s2", type=i)
    ap.add_argument("--z2", type=i)
    ap.add_argument("--m2")
    ap.add_argument("--k", type=i, help="nonce connu")
    ap.add_argument("--hash", default="sha256")
    a = ap.parse_args()
    n = a.order or ORDERS.get(a.curve or "", 0)
    if not n:
        ap.error("--curve ou --order requis")
    z1 = a.z1 if a.z1 is not None else hash_to_int(a.m1.encode(), n, a.hash)
    if a.k is None:
        z2 = a.z2 if a.z2 is not None else hash_to_int(a.m2.encode(), n, a.hash)
        k = recover_k(a.r, a.s1, z1, a.s2, z2, n)
        print(f"[+] k = {hex(k)}")
    else:
        k = a.k
    d = recover_d(a.r, a.s1, z1, k, n)
    print(f"[+] d = {d}\n    hex = {hex(d)}")
    try:
        print(f"    bytes = {d.to_bytes((d.bit_length() + 7) // 8, 'big')!r}")
    except Exception:
        pass


if __name__ == "__main__":
    main()
