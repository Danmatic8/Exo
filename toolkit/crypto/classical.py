#!/usr/bin/env python3
"""Chiffrements classiques : César/ROT, Atbash, Affine, Vigenère (casse automatique).

    python classical.py caesar  "PBATB{ebg13_vf_rnfl}"     # 26 décalages, le meilleur en premier
    python classical.py atbash  "XLMTL{...}"
    python classical.py affine  "..."                        # 312 couples (a,b)
    python classical.py vigenere -f long.txt                 # trouve longueur (IC) + clé (chi²)
    python classical.py vigenere -f long.txt --key SECRET    # déchiffre avec une clé connue
    python classical.py vigenere "..." --lang fr             # fréquences françaises

Rappels :
 * Indice de coïncidence (IC) : probabilité que deux lettres tirées au hasard soient égales.
   Anglais ≈ 0.066, français ≈ 0.078, aléatoire ≈ 0.038. Pour la bonne longueur L,
   chaque colonne (lettres i, i+L, ...) est un César -> IC « langue naturelle ».
 * Kasiski : les répétitions de trigrammes sont espacées d'un multiple de L.
 * Le flag CONGO{...} est un crib précieux : « CONGO » chiffré donne directement 5 lettres de clé.
"""
from __future__ import annotations

import argparse
import math
import os
import sys
from collections import Counter

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import EN_FREQ, FR_FREQ, find_flags  # noqa: E402

A = "abcdefghijklmnopqrstuvwxyz"


def shift_char(ch: str, k: int) -> str:
    if "a" <= ch <= "z":
        return chr((ord(ch) - 97 + k) % 26 + 97)
    if "A" <= ch <= "Z":
        return chr((ord(ch) - 65 + k) % 26 + 65)
    return ch


def caesar(text: str, k: int) -> str:
    return "".join(shift_char(c, k) for c in text)


def atbash(text: str) -> str:
    return "".join(
        chr(219 - ord(c)) if c.islower() else chr(155 - ord(c)) if c.isupper() else c for c in text
    )


def chi2(text: str, freq=EN_FREQ) -> float:
    letters = [c for c in text.lower() if c in A]
    n = len(letters) or 1
    cnt = Counter(letters)
    return sum((cnt.get(ch, 0) - n * freq[ch] / 100) ** 2 / (n * freq[ch] / 100) for ch in A)


def caesar_all(text: str, freq=EN_FREQ):
    """Renvoie les 26 décalages triés du plus probable au moins probable."""
    out = [(chi2(caesar(text, -k), freq), k, caesar(text, -k)) for k in range(26)]
    # bonus énorme si le flag apparaît (cas d'un texte très court)
    out = [(s - 1e6 if "CONGO{" in pt else s, k, pt) for s, k, pt in out]
    return sorted(out)


def affine_all(text: str, freq=EN_FREQ):
    out = []
    for a in range(1, 26, 2):
        if a == 13:
            continue
        ainv = pow(a, -1, 26)
        for b in range(26):
            def dec(c):
                if c.isalpha():
                    base = 65 if c.isupper() else 97
                    return chr(ainv * (ord(c) - base - b) % 26 + base)
                return c
            pt = "".join(dec(c) for c in text)
            out.append((chi2(pt, freq) - (1e6 if "CONGO{" in pt else 0), (a, b), pt))
    return sorted(out)


def ic(letters: str) -> float:
    n = len(letters)
    if n < 2:
        return 0.0
    return sum(v * (v - 1) for v in Counter(letters).values()) / (n * (n - 1))


def vigenere_decrypt(text: str, key: str) -> str:
    key = [ord(k.lower()) - 97 for k in key if k.isalpha()]
    out, j = [], 0
    for c in text:
        if c.isalpha():
            out.append(shift_char(c, -key[j % len(key)]))
            j += 1
        else:
            out.append(c)
    return "".join(out)


def kasiski(letters: str, maxlen: int = 20) -> Counter:
    """Compte les diviseurs des distances entre trigrammes répétés."""
    pos: dict[str, list[int]] = {}
    for i in range(len(letters) - 2):
        pos.setdefault(letters[i:i + 3], []).append(i)
    cnt: Counter = Counter()
    for p in pos.values():
        for a, b in zip(p, p[1:]):
            d = b - a
            for L in range(2, maxlen + 1):
                if d % L == 0:
                    cnt[L] += 1
    return cnt


def vigenere_crack(text: str, freq=EN_FREQ, maxlen: int = 20, top: int = 3):
    letters = "".join(c for c in text.lower() if c in A)
    target = 0.078 if freq is FR_FREQ else 0.066
    scored = []
    for L in range(1, maxlen + 1):
        avg = sum(ic(letters[i::L]) for i in range(L)) / L
        scored.append((abs(avg - target), L, avg))
    # Les multiples de la vraie longueur ont aussi un bon IC : on retient d'abord les
    # longueurs dont l'IC dépasse le seuil, de la plus petite à la plus grande.
    threshold = (target + 0.038) / 2 + 0.005
    good = sorted((L, d, avg) for d, L, avg in scored if avg >= threshold)
    ordered = [(d, L, avg) for L, d, avg in good] + sorted(x for x in scored if x[2] < threshold)
    results = []
    for _, L, avg in ordered[:top]:
        key = ""
        for i in range(L):
            col = letters[i::L]
            best = min(range(26), key=lambda k: chi2(caesar(col, -k), freq))
            key += A[best]
        results.append((L, avg, key, vigenere_decrypt(text, key)))
    # on préfère la plus petite longueur parmi celles qui donnent un bon IC (évite les multiples)
    return results, kasiski(letters, maxlen).most_common(5)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["caesar", "rot13", "atbash", "affine", "vigenere"])
    ap.add_argument("text", nargs="?")
    ap.add_argument("-f", "--file")
    ap.add_argument("--key")
    ap.add_argument("--lang", choices=["en", "fr"], default="en")
    a = ap.parse_args()
    text = open(a.file, encoding="utf-8", errors="ignore").read() if a.file else a.text
    if text is None:
        ap.error("texte ou -f requis")
    freq = FR_FREQ if a.lang == "fr" else EN_FREQ

    if a.mode == "rot13":
        print(caesar(text, 13))
    elif a.mode == "atbash":
        print(atbash(text))
    elif a.mode == "caesar":
        for s, k, pt in caesar_all(text, freq)[:5]:
            print(f"shift={k:2d}  {pt[:150]}")
    elif a.mode == "affine":
        for s, ab, pt in affine_all(text, freq)[:5]:
            print(f"(a,b)={ab}  {pt[:150]}")
    elif a.mode == "vigenere":
        if a.key:
            pt = vigenere_decrypt(text, a.key)
            print(pt)
        else:
            res, kas = vigenere_crack(text, freq)
            print(f"[i] Kasiski (longueur: votes) : {kas}")
            for L, avg, key, pt in res:
                print(f"[+] L={L} IC={avg:.4f} clé={key!r}\n    {pt[:200]}")
            pt = res[0][3]
    if a.mode in ("vigenere",) and find_flags(pt):
        print("FLAG :", find_flags(pt))


if __name__ == "__main__":
    main()
