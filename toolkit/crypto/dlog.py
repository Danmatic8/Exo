#!/usr/bin/env python3
"""Logarithme discret (Diffie-Hellman faible) : trouve a tel que g^a = A (mod p).

    python dlog.py -p P -g G -A A               # analyse + Pohlig-Hellman/BSGS
    python dlog.py -p P -g G -A A -B B          # calcule aussi le secret partagé B^a

Diagnostic automatique :
  * factorisation de p-1 : si p-1 est « friable » (que des petits facteurs) -> Pohlig-Hellman,
    instantané même pour p de 512+ bits. C'est LE piège classique de CTF.
  * sinon, si p est petit (< ~60 bits utiles pour le plus gros facteur) -> BSGS.
  * sinon : SageMath `discrete_log(Mod(A,p), Mod(g,p))` (Pohlig-Hellman + Pollard rho + index calculus)
    ou cado-nfs pour un vrai DLP 256 bits sans structure.

Pohlig-Hellman (à expliquer) : pour chaque q^e || p-1, on résout le log dans le sous-groupe
d'ordre q^e (petit), puis on recolle avec le théorème des restes chinois.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import crt, isqrt, l2b  # noqa: E402


def bsgs(g, A, p, order):
    """Baby-step giant-step : O(sqrt(order)) en temps et mémoire."""
    m = isqrt(order) + 1
    table = {}
    e = 1
    for j in range(m):
        table.setdefault(e, j)
        e = e * g % p
    factor = pow(g, -m, p)
    gamma = A
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * factor % p
    return None


def pohlig_hellman(g, A, p, order_factors: dict[int, int], order: int):
    residues, moduli = [], []
    for q, e in order_factors.items():
        qe = q ** e
        g_i = pow(g, order // qe, p)
        A_i = pow(A, order // qe, p)
        # log dans le sous-groupe d'ordre q^e, chiffre par chiffre en base q
        x = 0
        gamma = pow(g_i, q ** (e - 1), p)  # générateur d'ordre q
        for k in range(e):
            h = pow(pow(g_i, -x, p) * A_i % p, q ** (e - 1 - k), p)
            d = bsgs(gamma, h, p, q)
            if d is None:
                return None
            x += d * q ** k
        residues.append(x)
        moduli.append(qe)
    x, _ = crt(residues, moduli)
    return x


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    i = lambda x: int(x, 0)  # noqa: E731
    ap.add_argument("-p", type=i, required=True)
    ap.add_argument("-g", type=i, required=True)
    ap.add_argument("-A", type=i, required=True)
    ap.add_argument("-B", type=i, help="clé publique de l'autre partie (pour le secret partagé)")
    ap.add_argument("--limit", type=int, default=2 ** 40, help="taille max du plus gros facteur pour BSGS")
    a = ap.parse_args()
    p, g, A = a.p, a.g, a.A
    print(f"[i] p : {p.bit_length()} bits")
    try:
        from sympy import factorint
    except ImportError:
        sys.exit("pip install sympy")
    f = factorint(p - 1, limit=10 ** 7)
    print(f"[i] p-1 = {' * '.join(f'{q}^{e}' if e > 1 else str(q) for q, e in sorted(f.items()))}")
    from sympy import isprime
    big = max(f)
    if not isprime(big):
        print(f"[!] cofacteur non factorisé ({big.bit_length()} bits) : Pohlig-Hellman partiel impossible ici,"
              " essaie Sage / factordb.")
        sys.exit(1)
    if big > a.limit:
        print(f"[!] plus gros facteur premier de p-1 = {big.bit_length()} bits : trop gros pour BSGS. "
              "Si le secret a est petit, essaie quand même BSGS borné ; sinon Sage/cado-nfs.")
        sys.exit(1)
    x = pohlig_hellman(g, A, p, f, p - 1)
    if x is None or pow(g, x, p) != A % p:
        print("[-] échec (g n'engendre peut-être pas A ?)")
        sys.exit(1)
    print(f"[+] a = {x}")
    if a.B:
        s = pow(a.B, x, p)
        print(f"[+] secret partagé = {s}\n    hex={hex(s)}\n    bytes={l2b(s)!r}")
        print("    (souvent : clé AES = sha1/sha256(str(s) ou l2b(s))[:16] -> lis le code du challenge)")


if __name__ == "__main__":
    main()
