"""Utilitaires partagés par tout le toolkit (aucune dépendance externe obligatoire).

Importer depuis un script de résolution :
    import sys; sys.path.insert(0, "/chemin/vers/CTF-Training/toolkit")
    from common import *
"""
from __future__ import annotations

import math
import re
import string

FLAG_PREFIX = "CONGO"
FLAG_RE = re.compile(rb"CONGO\{[^\s{}]{1,200}\}")
PRINTABLE = set(string.printable.encode())


# ----------------------------------------------------------------- conversions
def l2b(n: int) -> bytes:
    """long_to_bytes sans pycryptodome."""
    if n == 0:
        return b"\x00"
    return n.to_bytes((n.bit_length() + 7) // 8, "big")


def b2l(b: bytes) -> int:
    return int.from_bytes(b, "big")


def xor(a: bytes, b: bytes) -> bytes:
    """XOR de a avec b répété (b sert de clé cyclique)."""
    return bytes(x ^ b[i % len(b)] for i, x in enumerate(a))


# ------------------------------------------------------------- arithmétique
def egcd(a: int, b: int) -> tuple[int, int, int]:
    """Renvoie (g, u, v) tels que a*u + b*v = g = pgcd(a, b). Itératif (pas de récursion)."""
    u0, u1, v0, v1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        u0, u1 = u1, u0 - q * u1
        v0, v1 = v1, v0 - q * v1
    return a, u0, v0


def invmod(a: int, n: int) -> int:
    return pow(a, -1, n)


def iroot(x: int, k: int) -> tuple[int, bool]:
    """Racine k-ième entière : (r, exact) avec r = floor(x ** (1/k))."""
    if x < 0:
        raise ValueError("x négatif")
    if x < 2:
        return x, True
    try:
        import gmpy2  # beaucoup plus rapide si dispo
        r, exact = gmpy2.iroot(gmpy2.mpz(x), k)
        return int(r), bool(exact)
    except ImportError:
        pass
    # Newton entier
    r = 1 << ((x.bit_length() + k - 1) // k)
    while True:
        y = ((k - 1) * r + x // r ** (k - 1)) // k
        if y >= r:
            break
        r = y
    while r ** k > x:
        r -= 1
    while (r + 1) ** k <= x:
        r += 1
    return r, r ** k == x


def isqrt(x: int) -> int:
    return math.isqrt(x)


def crt(residues: list[int], moduli: list[int]) -> tuple[int, int]:
    """Théorème des restes chinois. Renvoie (x, M) avec x ≡ r_i mod m_i."""
    x, M = 0, 1
    for m in moduli:
        M *= m
    for r, m in zip(residues, moduli):
        Mi = M // m
        x += r * Mi * invmod(Mi, m)
    return x % M, M


# ---------------------------------------------------------------- détection
# Exemples de format écrits dans les énoncés ("CONGO{...}") : jamais des flags.
FLAG_PLACEHOLDERS = {"CONGO{...}", "CONGO{…}", "CONGO{flag}", "CONGO{xxx}"}


def find_flags(data: bytes | str) -> list[str]:
    if isinstance(data, str):
        data = data.encode(errors="ignore")
    found = {m.decode(errors="replace") for m in FLAG_RE.findall(data)}
    return sorted(found - FLAG_PLACEHOLDERS)


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(b in PRINTABLE for b in data) / len(data)


def entropy(data: bytes) -> float:
    """Entropie de Shannon en bits/octet (≈8 = chiffré/compressé, ≈4.5 = texte)."""
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


# Fréquences des lettres en anglais et en français (en %), pour le scoring.
EN_FREQ = {
    "a": 8.2, "b": 1.5, "c": 2.8, "d": 4.3, "e": 12.7, "f": 2.2, "g": 2.0, "h": 6.1,
    "i": 7.0, "j": 0.15, "k": 0.77, "l": 4.0, "m": 2.4, "n": 6.7, "o": 7.5, "p": 1.9,
    "q": 0.095, "r": 6.0, "s": 6.3, "t": 9.1, "u": 2.8, "v": 0.98, "w": 2.4, "x": 0.15,
    "y": 2.0, "z": 0.074,
}
FR_FREQ = {
    "a": 7.6, "b": 0.9, "c": 3.3, "d": 3.7, "e": 14.7, "f": 1.1, "g": 0.9, "h": 0.7,
    "i": 7.5, "j": 0.6, "k": 0.05, "l": 5.5, "m": 3.0, "n": 7.1, "o": 5.8, "p": 2.5,
    "q": 1.4, "r": 6.7, "s": 7.9, "t": 7.2, "u": 6.3, "v": 1.8, "w": 0.05, "x": 0.4,
    "y": 0.3, "z": 0.3,
}


def english_score(data: bytes) -> float:
    """Score « ressemble à du texte » : plus c'est haut, plus c'est lisible.

    Fonctionne aussi pour le français (on récompense lettres fréquentes + espaces,
    on pénalise fortement les octets non imprimables).
    """
    score = 0.0
    for b in data:
        c = chr(b).lower()
        if c in EN_FREQ:
            score += EN_FREQ[c]
        elif c == " ":
            score += 13
        elif b in PRINTABLE:
            score += 0.5
        else:
            score -= 30
    return score / max(len(data), 1)


def hamming(a: bytes, b: bytes) -> int:
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))
