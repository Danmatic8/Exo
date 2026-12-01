#!/usr/bin/env python3
"""XOR : clé d'un octet, clé répétée (longueur inconnue), clair connu (crib).

    python xor_attack.py cipher.bin                 # auto : single-byte + repeating-key
    python xor_attack.py cipher.bin --keylen 5      # force la longueur de clé
    python xor_attack.py cipher.bin --crib CONGO{   # clair connu au début -> clé directe
    python xor_attack.py cipher.hex --hex           # entrée en hexadécimal
    python xor_attack.py cipher.txt --b64           # entrée en base64

Principe (à savoir expliquer) :
 * clé répétée de longueur L : les octets i, i+L, i+2L... sont XORés avec le MÊME octet de clé
   -> chaque « colonne » est un XOR à un octet, cassable par analyse de fréquence.
 * L se devine avec la distance de Hamming normalisée entre blocs consécutifs :
   pour la bonne L, on compare du texte XOR texte (peu de bits différents).
 * crib : c XOR m = k. Connaître « CONGO{ » donne directement 6 octets de clé.
"""
from __future__ import annotations

import argparse
import base64
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import english_score, find_flags, hamming, xor  # noqa: E402
from etapes import Etapes  # noqa: E402


def single_byte(data: bytes, top: int = 3):
    """Renvoie les `top` meilleures (score, clé, clair) pour un XOR à un octet."""
    res = []
    for k in range(256):
        pt = bytes(b ^ k for b in data)
        res.append((english_score(pt), k, pt))
    res.sort(reverse=True)
    return res[:top]


def guess_keylen(data: bytes, max_len: int = 40, top: int = 5):
    """Classe les longueurs de clé probables (distance de Hamming normalisée)."""
    scores = []
    for L in range(1, min(max_len, len(data) // 2) + 1):
        blocks = [data[i:i + L] for i in range(0, len(data) - L + 1, L)][:20]
        if len(blocks) < 2:
            continue
        d = sum(hamming(blocks[i], blocks[i + 1]) for i in range(len(blocks) - 1))
        scores.append((d / (L * (len(blocks) - 1)), L))
    scores.sort()
    return [L for _, L in scores[:top]]


def repeating_key(data: bytes, keylen: int) -> tuple[bytes, bytes]:
    key = bytes(single_byte(data[i::keylen], top=1)[0][1] for i in range(keylen))
    return key, xor(data, key)


def crib_key(data: bytes, crib: bytes, offset: int = 0) -> bytes:
    """Clair connu à `offset` -> octets de clé correspondants."""
    return bytes(data[offset + i] ^ crib[i] for i in range(len(crib)))


def crib_drag(data: bytes, crib: bytes):
    """Fait glisser le crib sur tout le chiffré (utile pour un keystream réutilisé / OTP à 2 messages)."""
    for off in range(len(data) - len(crib) + 1):
        k = crib_key(data, crib, off)
        if all(32 <= b < 127 for b in k):
            yield off, k


def load(path: str, hexa: bool, b64: bool) -> bytes:
    raw = open(path, "rb").read()
    if hexa:
        return bytes.fromhex(raw.decode().strip().replace(" ", "").replace("\n", ""))
    if b64:
        return base64.b64decode(raw.strip())
    return raw


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("file")
    ap.add_argument("--keylen", type=int)
    ap.add_argument("--crib", help="clair connu (ex: CONGO{)")
    ap.add_argument("--crib-offset", type=int, default=0)
    ap.add_argument("--hex", action="store_true")
    ap.add_argument("--b64", action="store_true")
    a = ap.parse_args()
    data = load(a.file, a.hex, a.b64)
    print(f"[i] {len(data)} octets")
    et = Etapes("xor_attack.py", a.file)
    fmt = "hexadécimal" if a.hex else "base64" if a.b64 else "binaire brut"
    et.etape(f"Lecture du chiffré ({fmt}, {len(data)} octets)",
             "XOR : c = m ⊕ k, et comme x ⊕ x = 0, on a aussi m = c ⊕ k et k = c ⊕ m", resultat=data)

    if a.crib:
        crib = a.crib.encode()
        k = crib_key(data, crib, a.crib_offset)
        print(f"[+] octets de clé déduits du crib : {k!r} ({k.hex()})")
        if a.keylen:
            # aligne la clé partielle sur sa position modulo keylen
            full = bytearray(a.keylen)
            for i, b in enumerate(k):
                full[(a.crib_offset + i) % a.keylen] = b
            print(f"[+] clé (positions inconnues = 0) : {bytes(full)!r}")
            print(xor(data, bytes(full)))
        else:
            # si la clé est plus courte que le crib, elle se répète dedans
            for L in range(1, len(k) + 1):
                if all(k[i] == k[i % L] for i in range(len(k))):
                    print(f"[+] clé périodique de longueur {L} : {k[:L]!r}")
                    pt = xor(data, k[:L] if a.crib_offset % L == 0 else
                             bytes(k[(i - a.crib_offset) % L] for i in range(L)))
                    print(pt)
                    print("FLAG :", find_flags(pt))
                    if find_flags(pt):
                        et.etape(f"Crib {a.crib!r} à la position {a.crib_offset}",
                                 "on connaît un bout du clair : k = c ⊕ m donne directement les octets de clé",
                                 f"bytes(c[{a.crib_offset} + i] ^ m[i] for i in range({len(crib)}))", k)
                        et.etape(f"La clé se répète : longueur {L}, clé {k[:L]!r}",
                                 "les octets de clé déduits sont périodiques : on XORe tout avec ce motif",
                                 f"xor(data, {k[:L]!r})", pt)
                        et.flag(find_flags(pt))
                    break
        return

    print("[*] XOR à un octet :")
    for s, k, pt in single_byte(data):
        print(f"    k=0x{k:02x} score={s:.2f} {pt[:80]!r}")
        if find_flags(pt):
            print("    FLAG :", find_flags(pt))
            et.etape("Essai des 256 clés d'un octet", "une clé d'un seul octet n'a que 256 valeurs : force "
                     "brute, chaque résultat est noté selon sa ressemblance à du texte (fréquences)")
            et.etape(f"Clé 0x{k:02x} retenue", "meilleur score de texte et CONGO{ présent",
                     f"python3 -c \"d=open('FICHIER','rb').read();print(bytes(b ^ 0x{k:02x} for b in d))\"", pt)
            et.flag(find_flags(pt))
            return

    lens = [a.keylen] if a.keylen else guess_keylen(data)
    print(f"[*] longueurs de clé candidates : {lens}")
    best = None
    for L in lens:
        key, pt = repeating_key(data, L)
        s = english_score(pt)
        print(f"    L={L:2d} score={s:.2f} key={key!r}  {pt[:60]!r}")
        if best is None or s > best[0]:
            best = (s, key, pt)
    # vérifie aussi les multiples / diviseurs : la vraie clé peut être un diviseur
    s, key, pt = best
    print(f"\n[+] meilleure clé : {key!r} ({key.hex()})\n{pt.decode(errors='replace')}")
    if find_flags(pt):
        print("FLAG :", find_flags(pt))
        et.etape("Longueur de clé par distance de Hamming",
                 "pour la bonne longueur L, deux blocs consécutifs donnent texte ⊕ texte (même clé) : peu de "
                 "bits différents. Pour une mauvaise L, la distance ressemble à de l'aléatoire",
                 resultat=f"longueurs candidates : {lens} -> L = {len(key)}")
        et.etape(f"Une colonne = un XOR à un octet -> clé {key!r}",
                 f"les octets i, i+{len(key)}, i+{2 * len(key)}... sont XORés avec le même octet : "
                 "on casse chaque colonne par fréquences")
        et.etape("Déchiffrement", "on XORe tout le chiffré avec la clé répétée",
                 f"python3 -c \"k={key!r};d=open('FICHIER','rb').read();"
                 f"print(bytes(b ^ k[i % len(k)] for i, b in enumerate(d)))\"", pt)
        et.question("Pourquoi réutiliser une clé courte casse le XOR, alors qu'un masque jetable (OTP) est "
                    "incassable ?")
        et.flag(find_flags(pt))


if __name__ == "__main__":
    main()
