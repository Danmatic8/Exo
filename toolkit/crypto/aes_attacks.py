#!/usr/bin/env python3
"""Attaques AES génériques basées sur un ORACLE (fonction que tu écris pour parler au serveur).

Tu fournis seulement la fonction qui interroge le service, le reste est générique :

    from crypto.aes_attacks import *

    # --- oracle ECB : renvoie AES-ECB(prefixe_inconnu? + ton_input + secret)
    def oracle(data: bytes) -> bytes:
        r.sendlineafter(b"> ", data.hex().encode())
        return bytes.fromhex(r.recvline().strip().decode())
    print(ecb_byte_at_a_time(oracle))

    # --- padding oracle : True si le padding PKCS#7 est valide
    def po(iv_and_ct: bytes) -> bool:
        return requests.get(URL, cookies={"auth": iv_and_ct.hex()}).status_code != 500
    print(padding_oracle_decrypt(ct_complet_avec_iv, po))

Contenu :
  detect_ecb(ct)                         blocs identiques -> ECB
  ecb_byte_at_a_time(oracle)             gère un préfixe aléatoire de taille fixe
  padding_oracle_decrypt(ct, oracle)     déchiffre tout (IV = 1er bloc par défaut)
  padding_oracle_encrypt(pt, oracle)     forge un chiffré valide pour un clair choisi
  cbc_bitflip(ct, pos, connu, voulu)     modifie le clair du bloc suivant via XOR
  ecb_cut_and_paste : voir docs (réordonner des blocs ECB)
"""
from __future__ import annotations

import string
from typing import Callable

BS = 16


def blocks(b: bytes, bs: int = BS) -> list[bytes]:
    return [b[i:i + bs] for i in range(0, len(b), bs)]


def pkcs7_pad(b: bytes, bs: int = BS) -> bytes:
    n = bs - len(b) % bs
    return b + bytes([n]) * n


def pkcs7_unpad(b: bytes) -> bytes:
    n = b[-1]
    if not 1 <= n <= len(b) or b[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return b[:-n]


def detect_ecb(ct: bytes, bs: int = BS) -> bool:
    bl = blocks(ct, bs)
    return len(bl) != len(set(bl))


# ===================================================================== ECB
def find_block_size(oracle: Callable[[bytes], bytes]) -> tuple[int, int]:
    """Renvoie (taille_bloc, nb_octets_à_ajouter_pour_un_nouveau_bloc)."""
    base = len(oracle(b""))
    for i in range(1, 65):
        L = len(oracle(b"A" * i))
        if L != base:
            return L - base, i
    raise RuntimeError("taille de bloc introuvable")


def find_prefix(oracle, bs: int) -> tuple[int, int]:
    """Préfixe inconnu devant notre input : renvoie (padding_à_ajouter, index_du_1er_bloc_contrôlé)."""
    for pad in range(bs):
        bl = blocks(oracle(b"X" * pad + b"A" * (2 * bs)), bs)
        for i in range(len(bl) - 1):
            if bl[i] == bl[i + 1]:
                return pad, i
    raise RuntimeError("préfixe non détecté (oracle non ECB ?)")


def ecb_byte_at_a_time(oracle: Callable[[bytes], bytes], charset: bytes | None = None,
                       stop: bytes = b"}", verbose: bool = True) -> bytes:
    """AES-ECB(prefix + input + SECRET) : récupère SECRET octet par octet.

    Idée : on aligne pour que le prochain octet inconnu soit le DERNIER d'un bloc,
    puis on essaie les 256 valeurs (ou un charset) jusqu'à obtenir le même bloc chiffré.
    """
    bs, _ = find_block_size(oracle)
    assert detect_ecb(oracle(b"A" * 64), bs), "le mode n'est pas ECB"
    pad, start = find_prefix(oracle, bs)
    filler = b"X" * pad
    cs = charset or (string.printable.encode())
    others = bytes(b for b in range(256) if b not in cs)
    secret = b""
    while True:
        k = len(secret)
        align = b"A" * (bs - 1 - k % bs)
        blk = start + k // bs
        target = blocks(oracle(filler + align), bs)
        if blk >= len(target):
            break
        target = target[blk]
        known = (align + secret)[-(bs - 1):]
        found = None
        for c in cs + others:
            if blocks(oracle(filler + known + bytes([c])), bs)[start] == target:
                found = c
                break
        if found is None or found == 1:  # 0x01 = début du padding PKCS#7 -> fin du secret
            break
        secret += bytes([found])
        if verbose:
            print(f"\r[ecb] {secret!r}", end="", flush=True)
        if secret.endswith(stop):
            break
    if verbose:
        print()
    return secret


# ============================================================ PADDING ORACLE
def _attack_block(prev: bytes, block: bytes, oracle, bs: int) -> bytes:
    """Renvoie D(block) (état intermédiaire) ; le clair = D(block) XOR prev."""
    inter = bytearray(bs)
    for i in range(bs - 1, -1, -1):
        padv = bs - i
        fake = bytearray(bs)
        for j in range(i + 1, bs):
            fake[j] = inter[j] ^ padv
        found = False
        for g in range(256):
            fake[i] = g
            if oracle(bytes(fake) + block):
                if i == bs - 1:
                    # faux positif possible (ex : le clair se termine déjà par 02 02) :
                    # on modifie l'avant-dernier octet ; si c'est toujours valide, c'est bien 0x01
                    chk = bytearray(fake)
                    chk[i - 1] ^= 0xFF
                    if not oracle(bytes(chk) + block):
                        continue
                inter[i] = g ^ padv
                found = True
                break
        if not found:
            raise RuntimeError(f"aucun octet valide en position {i} : oracle incorrect ?")
    return bytes(inter)


def padding_oracle_decrypt(ct: bytes, oracle: Callable[[bytes], bool], iv: bytes | None = None,
                           bs: int = BS, verbose: bool = True) -> bytes:
    """ct = IV || C1 || C2 ... (ou passe iv= séparément). oracle(iv||c) -> True si padding OK."""
    data = (iv or b"") + ct
    bl = blocks(data, bs)
    pt = b""
    for k in range(1, len(bl)):
        inter = _attack_block(bl[k - 1], bl[k], oracle, bs)
        pt += bytes(a ^ b for a, b in zip(inter, bl[k - 1]))
        if verbose:
            print(f"[po] bloc {k}/{len(bl) - 1} : {pt!r}")
    try:
        return pkcs7_unpad(pt)
    except ValueError:
        return pt


def padding_oracle_encrypt(plaintext: bytes, oracle: Callable[[bytes], bool], bs: int = BS) -> bytes:
    """Forge IV||C1..Cn qui se déchiffre en `plaintext` sans connaître la clé."""
    pb = blocks(pkcs7_pad(plaintext, bs), bs)
    cur = bytes(bs)  # dernier bloc arbitraire
    out = [cur]
    for p in reversed(pb):
        inter = _attack_block(bytes(bs), cur, oracle, bs)
        cur = bytes(a ^ b for a, b in zip(inter, p))
        out.insert(0, cur)
    return b"".join(out)


# ================================================================ CBC bitflip
def cbc_bitflip(ct: bytes, pos: int, known: bytes, wanted: bytes, bs: int = BS) -> bytes:
    """Le clair à l'offset `pos` (dans le texte COMPLET, IV compris en tête de ct) vaut `known` ;
    on veut `wanted`. On XOR le bloc précédent : P_i = D(C_i) XOR C_{i-1}.
    Attention : le bloc précédent devient illisible (garbage)."""
    ct = bytearray(ct)
    for i, (k, w) in enumerate(zip(known, wanted)):
        ct[pos + i - bs] ^= k ^ w
    return bytes(ct)


if __name__ == "__main__":
    print(__doc__)
