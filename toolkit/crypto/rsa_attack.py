#!/usr/bin/env python3
"""RSA : lance automatiquement toutes les attaques classiques de CTF.

Usage rapide :
    python rsa_attack.py -n N -e E -c C              # une seule clé
    python rsa_attack.py -f params.txt               # fichier contenant n=, e=, c= (plusieurs jeux OK)
    python rsa_attack.py -n N -e 3 -c C --hastad ... # voir --help

Attaques testées, dans l'ordre (de la moins chère à la plus chère) :
    1. n premier                         -> phi = n - 1
    2. petit e sans padding (m^e < n)    -> racine e-ième, + essais c + k*n
    3. petits facteurs (trial division)  -> n = p * (n/p)
    4. Fermat (p et q proches)
    5. Wiener (d petit, e très grand)
    6. Pollard p-1 (p-1 friable)
    7. factorisation sympy (n petit, < ~200 bits)
  Attaques multi-clés (si plusieurs jeux de paramètres) :
    8. facteur commun entre deux modules (pgcd)
    9. module commun (même n, e1 != e2, même message)
   10. Håstad broadcast (même petit e, n différents, même message)

Chaque attaque explique en une ligne POURQUOI elle marche : relis-les, le write-up
de la finale doit montrer que tu as compris.
"""
from __future__ import annotations

import argparse
import math
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from common import crt, egcd, find_flags, invmod, iroot, isqrt, l2b  # noqa: E402
from etapes import Etapes  # noqa: E402


# ============================================================ outils de base
def phi_from_factors(factors: dict[int, int]) -> int:
    phi = 1
    for p, k in factors.items():
        phi *= (p - 1) * p ** (k - 1)
    return phi


def decrypt_with_factors(c: int, e: int, n: int, factors: dict[int, int]) -> int | None:
    phi = phi_from_factors(factors)
    if math.gcd(e, phi) != 1:
        return None
    d = invmod(e, phi)
    return pow(c, d, n)


def factors_pq(p: int, q: int) -> dict[int, int]:
    return {p: 2} if p == q else {p: 1, q: 1}


# ============================================================ attaques 1 clé
def attack_prime_n(n, e, c):
    """n est premier : phi(n) = n - 1, donc d = e^-1 mod (n-1)."""
    try:
        from sympy import isprime
    except ImportError:
        return None
    if isprime(n):
        return decrypt_with_factors(c, e, n, {n: 1})
    return None


def attack_small_e(n, e, c, max_k=3000):
    """Sans padding, si m^e < n le modulo ne « boucle » pas : m = racine e-ième de c.
    Si m^e dépasse un peu n, on essaie c + k*n pour k petit."""
    if e > 65537:
        return None
    for k in range(max_k if e <= 17 else 1):
        m, exact = iroot(c + k * n, e)
        if exact:
            return m
    return None


def attack_trial(n, e, c, bound=1_000_000):
    """Un des facteurs est minuscule : simple division."""
    if n % 2 == 0:
        return decrypt_with_factors(c, e, n, factors_pq(2, n // 2)) if n > 2 else None
    p = 3
    while p < bound:
        if n % p == 0:
            return _decrypt_two(c, e, n, p)
        p += 2
    return None


def attack_fermat(n, e, c, max_iter=2_000_000):
    """p et q très proches : n = a² - b² avec a ≈ sqrt(n)."""
    a = isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_iter):
        b2 = a * a - n
        b = isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return decrypt_with_factors(c, e, n, factors_pq(p, q))
        a += 1
    return None


def _convergents(num, den):
    """Réduites de la fraction continue de num/den."""
    h0, h1, k0, k1 = 0, 1, 1, 0
    while den:
        a = num // den
        num, den = den, num - a * den
        h0, h1 = h1, a * h1 + h0
        k0, k1 = k1, a * k1 + k0
        yield h1, k1


def attack_wiener(n, e, c):
    """d < n^0.25 / 3 : k/d est une réduite de e/n (fraction continue). Indice : e énorme."""
    for k, d in _convergents(e, n):
        if k == 0 or (e * d - 1) % k:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1  # p + q
        disc = s * s - 4 * n
        if disc >= 0:
            r = isqrt(disc)
            if r * r == disc:
                return pow(c, d, n)
    return None


def attack_pollard_pm1(n, e, c, bound=200_000):
    """p - 1 n'a que des petits facteurs premiers : a^(B!) - 1 partage p avec n."""
    a = 2
    for j in range(2, bound):
        a = pow(a, j, n)
        if j % 1000 == 0 or j == bound - 1:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return _decrypt_two(c, e, n, g)
            if g == n:
                return None
    return None


def attack_sympy_factor(n, e, c, max_bits=220):
    """n petit : on le factorise directement (sympy). Pour plus gros : yafu / cado-nfs / factordb."""
    if n.bit_length() > max_bits:
        return None
    try:
        from sympy import factorint
    except ImportError:
        return None
    f = factorint(n)
    return decrypt_with_factors(c, e, n, f)


def _decrypt_two(c, e, n, p):
    q = n // p
    try:
        from sympy import factorint, isprime
        if not isprime(q) and q.bit_length() <= 220:
            f = factorint(q)
            f[p] = f.get(p, 0) + 1
            return decrypt_with_factors(c, e, n, f)
    except ImportError:
        pass
    return decrypt_with_factors(c, e, n, factors_pq(p, q))


SINGLE_KEY_ATTACKS = [
    attack_prime_n,
    attack_small_e,
    attack_trial,
    attack_fermat,
    attack_wiener,
    attack_pollard_pm1,
    attack_sympy_factor,
]


# ============================================================ attaques multi-clés
def attack_common_factor(keys):
    """Deux modules partagent un premier : pgcd(n1, n2) = p."""
    out = []
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            ni, nj = keys[i]["n"], keys[j]["n"]
            g = math.gcd(ni, nj)
            if 1 < g < ni:
                for k in (keys[i], keys[j]):
                    if "c" in k:
                        out.append(_decrypt_two(k["c"], k["e"], k["n"], g))
    return out


def common_modulus(n, e1, c1, e2, c2):
    """Même m, même n, e1 et e2 premiers entre eux : Bézout e1*u + e2*v = 1
    => c1^u * c2^v = m^(e1*u + e2*v) = m (mod n)."""
    g, u, v = egcd(e1, e2)
    if g != 1:
        return None
    if u < 0:
        c1, u = invmod(c1, n), -u
    if v < 0:
        c2, v = invmod(c2, n), -v
    return pow(c1, u, n) * pow(c2, v, n) % n


def attack_common_modulus(keys):
    out = []
    for i in range(len(keys)):
        for j in range(i + 1, len(keys)):
            a, b = keys[i], keys[j]
            if a["n"] == b["n"] and a["e"] != b["e"] and "c" in a and "c" in b:
                m = common_modulus(a["n"], a["e"], a["c"], b["e"], b["c"])
                if m is not None:
                    out.append(m)
    return out


def hastad(ns, cs, e):
    """Même m chiffré avec le même petit e pour e destinataires :
    CRT donne m^e mod (n1*n2*...*ne) = m^e (exact), puis racine e-ième."""
    x, _ = crt(cs, ns)
    m, exact = iroot(x, e)
    return m if exact else None


def attack_hastad(keys):
    by_e: dict[int, list] = {}
    for k in keys:
        if "c" in k:
            by_e.setdefault(k["e"], []).append(k)
    out = []
    for e, ks in by_e.items():
        if e <= 17 and len(ks) >= e:
            ks = ks[:e] if len(ks) >= e else ks
            m = hastad([k["n"] for k in ks], [k["c"] for k in ks], e)
            if m:
                out.append(m)
    return out


MULTI_KEY_ATTACKS = [attack_common_factor, attack_common_modulus, attack_hastad]


# ============================================================ orchestration
def report(name, m):
    data = l2b(m)
    flags = find_flags(data)
    print(f"[+] {name} -> m = {m if m.bit_length() < 128 else hex(m)[:66] + '...'}")
    print(f"    bytes : {data!r}"[:400])
    if flags:
        print(f"    FLAG  : {', '.join(flags)}")
    return data


# Pour le journal ETAPES.md : comment refaire chaque attaque à la main (Python, venv ctf).
A_LA_MAIN = {
    "attack_prime_n": "d = pow(e, -1, n - 1); m = pow(c, d, n)",
    "attack_small_e": "import gmpy2; m, exact = gmpy2.iroot(c, e)   # exact doit valoir True",
    "attack_trial": "p = next(p for p in range(2, 10**6) if n % p == 0); q = n // p",
    "attack_fermat": "a = isqrt(n) + 1 ; augmenter a jusqu'à ce que a*a - n soit un carré b*b ; p, q = a - b, a + b",
    "attack_wiener": "parcourir les réduites k/d de e/n (fraction continue) ; tester m = pow(c, d, n)",
    "attack_pollard_pm1": "a = 2 ; pour j = 2..B : a = pow(a, j, n) ; p = gcd(a - 1, n)",
    "attack_sympy_factor": "from sympy import factorint; factorint(n)   # ou factordb.com",
    "attack_common_factor": "from math import gcd; p = gcd(n1, n2); q1 = n1 // p",
    "attack_common_modulus": "g, u, v = egcd(e1, e2)  # e1*u + e2*v = 1 ; m = pow(c1, u, n) * pow(c2, v, n) % n",
    "attack_hastad": "x = CRT([c1, c2, c3], [n1, n2, n3]) ; m = gmpy2.iroot(x, e)[0]",
}
FINALE = "phi = (p - 1) * (q - 1); d = pow(e, -1, phi); m = pow(c, d, n)"


def documenter(et, keys, name, atk, tried, m, e, n, c):
    """Remplit le journal ETAPES.md pour une attaque réussie."""
    et.etape("Lecture des paramètres",
             "le fichier contient n (module), e (exposant public) et c (chiffré) : c = m^e mod n",
             resultat=", ".join(f"n={k['n'].bit_length()} bits e={k['e']}" for k in keys))
    if tried:
        et.etape("Attaques essayées sans succès", "on teste de la moins chère à la plus chère",
                 resultat=", ".join(tried))
    doc = " ".join((atk.__doc__ or "").split())
    main = A_LA_MAIN.get(atk.__name__)
    if atk.__name__ not in ("attack_small_e", "attack_common_modulus", "attack_hastad", "attack_wiener"):
        main = f"{main} ; puis {FINALE}" if main else FINALE
    et.etape(f"Attaque réussie : {name}", doc, main)
    if c is not None:
        et.etape("Vérification", "on rechiffre m : m^e mod n doit redonner exactement c",
                 f"assert pow(m, {e}, n) == c", "OK" if pow(m, e, n) == c % n else "non vérifiable")
    et.etape("Conversion entier -> texte", "m est un entier : ses octets (big-endian) forment le message",
             "from Crypto.Util.number import long_to_bytes; print(long_to_bytes(m))", l2b(m))
    et.question("Quelle propriété des paramètres (taille de e, de d, proximité de p et q, réutilisation...) "
                "rendait cette attaque possible ? Montre-la avec les vraies valeurs.")


def run_all(keys, quiet=False, et=None):
    results = []
    tried = []
    for idx, k in enumerate(keys):
        if "c" not in k:
            continue
        for atk in SINGLE_KEY_ATTACKS:
            if not quiet:
                print(f"[*] clé {idx}: {atk.__name__} ...", flush=True)
            try:
                m = atk(k["n"], k["e"], k["c"])
            except Exception as exc:  # une attaque qui plante ne doit pas tout bloquer
                print(f"    ! {atk.__name__} : {exc}")
                continue
            if m is not None and pow(m, k["e"], k["n"]) == k["c"] % k["n"]:
                data = report(f"clé {idx} / {atk.__name__}", m)
                results.append(data)
                if et and find_flags(data):
                    documenter(et, keys, f"clé {idx} / {atk.__name__}", atk, tried, m, k["e"], k["n"], k["c"])
                    et.flag(find_flags(data))
                    et = None  # un seul journal par exécution
                break
            tried.append(atk.__name__)
    if len(keys) > 1:
        for atk in MULTI_KEY_ATTACKS:
            if not quiet:
                print(f"[*] multi-clés: {atk.__name__} ...", flush=True)
            for m in atk(keys):
                if m is not None:
                    data = report(atk.__name__, m)
                    results.append(data)
                    if et and find_flags(data):
                        documenter(et, keys, atk.__name__, atk, tried, m, keys[0]["e"], keys[0]["n"], None)
                        et.flag(find_flags(data))
                        et = None
            tried.append(atk.__name__)
    if not results:
        print("[-] Rien trouvé. Pistes : factordb.com, RsaCtfTool, yafu/cado-nfs, "
              "relire l'énoncé (fuite de p, dp, bits de d ? -> Coppersmith/Sage).")
    return results


INT_RE = re.compile(r"\b(n|e|c|N|E|C)\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)")


def parse_file(path):
    """Lit un fichier contenant des lignes n = ..., e = ..., c = ... (plusieurs jeux possibles)."""
    keys, cur = [], {}
    for name, val in INT_RE.findall(open(path, encoding="utf-8", errors="ignore").read()):
        name = name.lower()
        if name in cur:  # nouveau jeu de paramètres
            keys.append(cur)
            cur = {}
        cur[name] = int(val, 0)
    if cur:
        keys.append(cur)
    # propage n / e manquants (ex : un seul n, deux couples e/c)
    for i, k in enumerate(keys):
        for field in ("n", "e"):
            if field not in k:
                for prev in reversed(keys[:i]):
                    if field in prev:
                        k[field] = prev[field]
                        break
        k.setdefault("e", 65537)
    return [k for k in keys if "n" in k]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", type=lambda x: int(x, 0))
    ap.add_argument("-e", type=lambda x: int(x, 0), default=65537)
    ap.add_argument("-c", type=lambda x: int(x, 0))
    ap.add_argument("-p", type=lambda x: int(x, 0), help="facteur connu -> déchiffrement direct")
    ap.add_argument("-f", "--file", help="fichier avec n=, e=, c= (un ou plusieurs jeux)")
    args = ap.parse_args()

    if args.file:
        keys = parse_file(args.file)
    elif args.n and args.c:
        keys = [{"n": args.n, "e": args.e, "c": args.c}]
    else:
        ap.error("donne -n/-c ou -f")
    print(f"[i] {len(keys)} jeu(x) de paramètres : " +
          ", ".join(f"n={k['n'].bit_length()}b e={k['e']}" for k in keys))
    et = Etapes("rsa_attack.py", args.file)
    if args.p:
        k = keys[0]
        m = _decrypt_two(k["c"], k["e"], k["n"], args.p)
        data = report("facteur fourni", m)
        if m is not None and find_flags(data):
            et.etape("Facteur p fourni", "connaître p donne q = n // p, donc phi(n) et d", f"q = n // p ; {FINALE}")
            et.etape("Conversion entier -> texte", "les octets de m forment le message",
                     "long_to_bytes(m)", data)
            et.flag(find_flags(data))
        return
    run_all(keys, et=et)


if __name__ == "__main__":
    main()
