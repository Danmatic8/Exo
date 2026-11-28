#!/usr/bin/env python3
"""Hash length extension (MD5 / SHA1 / SHA256 / SHA512) en Python pur — remplace hashpump.

    python hash_ext.py -a sha1 -s <hash_connu> -d "data" -x "&admin=1" -k 16
    python hash_ext.py -a sha256 -s <hash> -d "data" -x ";admin=1" --kmin 1 --kmax 64

Sortie : nouveau hash + nouveau message (en hex et en URL-encodé), pour chaque longueur
de secret essayée (on ne connaît souvent pas la longueur -> on boucle, 10 essais max au CTF !
=> tester d'abord contre le serveur si possible, PAS en soumettant des flags).

Pourquoi ça marche : MD5/SHA1/SHA2 (Merkle-Damgård) : le hash final EST l'état interne
après le dernier bloc. H(secret || msg || padding || ajout) se calcule donc en repartant
de cet état, sans connaître le secret — il suffit de connaître sa LONGUEUR pour reproduire
le padding. Contre-mesure : HMAC. (SHA3 et HMAC ne sont pas vulnérables.)
"""
from __future__ import annotations

import argparse
import struct
import urllib.parse


def _rol(x, n, w=32):
    return ((x << n) | (x >> (w - n))) & ((1 << w) - 1)


def _ror(x, n, w=32):
    return ((x >> n) | (x << (w - n))) & ((1 << w) - 1)


# ------------------------------------------------------------------- MD5
_MD5_S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
_MD5_K = [int(abs(__import__("math").sin(i + 1)) * 2 ** 32) & 0xFFFFFFFF for i in range(64)]


def _md5_compress(st, blk):
    M = struct.unpack("<16I", blk)
    a, b, c, d = st
    for i in range(64):
        if i < 16:
            f, g = (b & c) | (~b & d), i
        elif i < 32:
            f, g = (d & b) | (~d & c), (5 * i + 1) % 16
        elif i < 48:
            f, g = b ^ c ^ d, (3 * i + 5) % 16
        else:
            f, g = c ^ (b | (~d & 0xFFFFFFFF)), (7 * i) % 16
        f = (f + a + _MD5_K[i] + M[g]) & 0xFFFFFFFF
        a, d, c = d, c, b
        b = (b + _rol(f, _MD5_S[i])) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(st, (a, b, c, d))]


# ------------------------------------------------------------------- SHA1
def _sha1_compress(st, blk):
    w = list(struct.unpack(">16I", blk))
    for i in range(16, 80):
        w.append(_rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1))
    a, b, c, d, e = st
    for i in range(80):
        if i < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif i < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif i < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        t = (_rol(a, 5) + (f & 0xFFFFFFFF) + e + k + w[i]) & 0xFFFFFFFF
        a, b, c, d, e = t, a, _rol(b, 30), c, d
    return [(x + y) & 0xFFFFFFFF for x, y in zip(st, (a, b, c, d, e))]


# ----------------------------------------------------------------- SHA256
_K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def _sha256_compress(st, blk):
    w = list(struct.unpack(">16I", blk))
    for i in range(16, 64):
        s0 = _ror(w[i - 15], 7) ^ _ror(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _ror(w[i - 2], 17) ^ _ror(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF)
    a, b, c, d, e, f, g, h = st
    for i in range(64):
        S1 = _ror(e, 6) ^ _ror(e, 11) ^ _ror(e, 25)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + _K256[i] + w[i]) & 0xFFFFFFFF
        S0 = _ror(a, 2) ^ _ror(a, 13) ^ _ror(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xFFFFFFFF
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & 0xFFFFFFFF, c, b, a, (t1 + t2) & 0xFFFFFFFF
    return [(x + y) & 0xFFFFFFFF for x, y in zip(st, (a, b, c, d, e, f, g, h))]


# ----------------------------------------------------------------- SHA512
_K512 = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc, 0x3956c25bf348b538,
    0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118, 0xd807aa98a3030242, 0x12835b0145706fbe,
    0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2, 0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235,
    0xc19bf174cf692694, 0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5, 0x983e5152ee66dfab,
    0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4, 0xc6e00bf33da88fc2, 0xd5a79147930aa725,
    0x06ca6351e003826f, 0x142929670a0e6e70, 0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df, 0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30, 0xd192e819d6ef5218,
    0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8, 0x19a4c116b8d2d0c8, 0x1e376c085141ab53,
    0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8, 0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3, 0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b, 0xca273eceea26619c,
    0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178, 0x06f067aa72176fba, 0x0a637dc5a2c898a6,
    0x113f9804bef90dae, 0x1b710b35131c471b, 0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c, 0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
]
M64 = (1 << 64) - 1


def _sha512_compress(st, blk):
    w = list(struct.unpack(">16Q", blk))
    r = lambda x, n: _ror(x, n, 64)  # noqa: E731
    for i in range(16, 80):
        s0 = r(w[i - 15], 1) ^ r(w[i - 15], 8) ^ (w[i - 15] >> 7)
        s1 = r(w[i - 2], 19) ^ r(w[i - 2], 61) ^ (w[i - 2] >> 6)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M64)
    a, b, c, d, e, f, g, h = st
    for i in range(80):
        S1 = r(e, 14) ^ r(e, 18) ^ r(e, 41)
        ch = (e & f) ^ (~e & g)
        t1 = (h + S1 + ch + _K512[i] + w[i]) & M64
        S0 = r(a, 28) ^ r(a, 34) ^ r(a, 39)
        maj = (a & b) ^ (a & c) ^ (b & c)
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M64, c, b, a, (t1 + S0 + maj) & M64
    return [(x + y) & M64 for x, y in zip(st, (a, b, c, d, e, f, g, h))]


# (compression, nb_mots_état, format_mot, taille_bloc, taille_champ_longueur, endianness_longueur)
ALGOS = {
    "md5": (_md5_compress, 4, "<I", 64, 8, "<Q"),
    "sha1": (_sha1_compress, 5, ">I", 64, 8, ">Q"),
    "sha256": (_sha256_compress, 8, ">I", 64, 8, ">Q"),
    "sha512": (_sha512_compress, 8, ">Q", 128, 16, ">QQ"),
}


def md_padding(msg_len: int, algo: str) -> bytes:
    _, _, _, bs, lf, lfmt = ALGOS[algo]
    pad = b"\x80" + b"\x00" * ((bs - lf - 1 - msg_len) % bs)
    bits = msg_len * 8
    return pad + (struct.pack(lfmt, 0, bits) if lf == 16 else struct.pack(lfmt, bits))


def extend(algo: str, known_hash: str, original: bytes, append: bytes, secret_len: int):
    """Renvoie (nouveau_hash_hex, nouveau_message) — nouveau_message ne contient PAS le secret."""
    comp, nw, wfmt, bs, _, _ = ALGOS[algo]
    wsize = struct.calcsize(wfmt)
    raw = bytes.fromhex(known_hash)
    st = list(struct.unpack(wfmt[0] + wfmt[1] * nw, raw))
    glue = md_padding(secret_len + len(original), algo)
    forged_len = secret_len + len(original) + len(glue)  # multiple de bs
    tail = append + md_padding(forged_len + len(append), algo)
    for i in range(0, len(tail), bs):
        st = comp(st, tail[i:i + bs])
    new_hash = struct.pack(wfmt[0] + wfmt[1] * nw, *st).hex()
    assert len(new_hash) == nw * wsize * 2
    return new_hash, original + glue + append


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-a", "--algo", choices=ALGOS, required=True)
    ap.add_argument("-s", "--signature", required=True, help="hash connu (hex) de secret||data")
    ap.add_argument("-d", "--data", required=True, help="message original connu")
    ap.add_argument("-x", "--append", required=True, help="données à ajouter")
    ap.add_argument("-k", "--keylen", type=int, help="longueur du secret (si connue)")
    ap.add_argument("--kmin", type=int, default=1)
    ap.add_argument("--kmax", type=int, default=32)
    a = ap.parse_args()
    lens = [a.keylen] if a.keylen else range(a.kmin, a.kmax + 1)
    for k in lens:
        h, msg = extend(a.algo, a.signature, a.data.encode(), a.append.encode(), k)
        print(f"[k={k}] hash={h}\n       msg(hex)={msg.hex()}\n       msg(url)={urllib.parse.quote_from_bytes(msg)}")


if __name__ == "__main__":
    main()
