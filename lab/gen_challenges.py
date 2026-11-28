#!/usr/bin/env python3
"""Génère un LAB d'entraînement calqué sur les 20 épreuves types du guide CongoCTF 2026.

    python gen_challenges.py            # (re)génère tout avec de NOUVEAUX flags aléatoires
    python gen_challenges.py --seed 42  # reproductible

Sortie :
    challenges/cXX_*/   crypto  (fichiers prêts à attaquer)
    challenges/rXX_*/   reverse (binaires à compiler : bash build_reverse.sh, dans WSL/Kali)
    challenges/.answers.json   <- NE PAS OUVRIR pendant l'entraînement (sert aux tests/serveurs)
    .sources/                  <- sources C/Python des reverse (spoiler !)

Chaque régénération change les flags : tu peux refaire le lab plusieurs fois en te chronométrant.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import py_compile
import random
import shutil
import string

from Crypto.Cipher import AES
from Crypto.Util.number import bytes_to_long, getPrime, inverse, isPrime, long_to_bytes
from Crypto.Util.Padding import pad

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("LAB_OUT", os.path.join(HERE, "challenges"))
SRC = os.environ.get("LAB_SRC", os.path.join(HERE, ".sources"))

TEXT = (
    "Cryptography is the practice and study of techniques for secure communication in the presence "
    "of adversarial behavior. More generally, cryptography is about constructing and analyzing protocols "
    "that prevent third parties or the public from reading private messages. Modern cryptography exists at "
    "the intersection of the disciplines of mathematics, computer science, information security, electrical "
    "engineering, digital signal processing, physics, and others. Core concepts related to information "
    "security such as data confidentiality, data integrity, authentication, and non repudiation are also "
    "central to cryptography. Before the modern era, cryptography was effectively synonymous with "
    "encryption, converting readable information from plaintext to unintelligible nonsense text, which can "
    "only be read by reversing the process. The sender of an encrypted message shares the decryption "
    "technique only with the intended recipients to preclude access from adversaries. The cryptography "
    "literature often uses the names Alice for the sender, Bob for the intended recipient, and Eve for the "
    "eavesdropper. Since the development of rotor cipher machines in World War One and the advent of "
    "computers in World War Two, cryptography methods have become increasingly complex and their "
    "applications more varied. The flag for this exercise is written at the very end of this message. "
)

answers: dict = {}
R = random.Random()


def rflag(tag: str, letters_only=False) -> str:
    alpha = string.ascii_lowercase if letters_only else string.ascii_lowercase + string.digits
    body = "".join(R.choice(alpha) for _ in range(8))
    return f"CONGO{{{tag}_{body}}}"


def wdir(name: str) -> str:
    d = os.path.join(OUT, name)
    os.makedirs(d, exist_ok=True)
    return d


def write(name: str, fname: str, content, mode="w"):
    with open(os.path.join(wdir(name), fname), mode) as f:
        f.write(content)


def rot13(s: str) -> str:
    return s.translate(str.maketrans(string.ascii_letters,
                                     string.ascii_lowercase[13:] + string.ascii_lowercase[:13] +
                                     string.ascii_uppercase[13:] + string.ascii_uppercase[:13]))


# =================================================================== CRYPTO
def c01():
    flag = rflag("rot13")
    write("c01_rotten", "cipher.txt", rot13(flag) + "\n")
    write("c01_rotten", "README.md", "Indice : « Jules » aimait les nombres premiers... ou pas.\n")
    answers["c01_rotten"] = {"flag": flag}


def c02():
    flag = rflag("x0r")
    key = bytes(R.randrange(256) for _ in range(5))
    pt = (TEXT + flag).encode()
    write("c02_xor", "cipher.bin", bytes(b ^ key[i % 5] for i, b in enumerate(pt)), "wb")
    write("c02_xor", "README.md", "Chiffré par XOR avec une clé répétée de longueur inconnue (< 16).\n")
    answers["c02_xor"] = {"flag": flag, "key": key.hex()}


def c03():
    flag = rflag("smalle")
    p, q = getPrime(1024), getPrime(1024)
    n, e = p * q, 3
    c = pow(bytes_to_long(flag.encode()), e, n)
    write("c03_rsa_e3", "params.txt", f"n = {n}\ne = {e}\nc = {c}\n")
    answers["c03_rsa_e3"] = {"flag": flag}


def c04():
    flag = rflag("ecb")
    answers["c04_ecb"] = {"flag": flag, "key": os.urandom(16).hex(), "prefix": os.urandom(R.randrange(0, 16)).hex()}
    write("c04_ecb", "README.md",
          "Service : `python lab/servers.py ecb --port 9001` puis `nc 127.0.0.1 9001`.\n"
          "Le serveur chiffre AES-ECB(prefixe_secret || ton_input || flag).\n")


def c05():
    flag = rflag("commonmod")
    p, q = getPrime(1024), getPrime(1024)
    n = p * q
    m = bytes_to_long(flag.encode())
    write("c05_common_modulus", "params.txt",
          f"n = {n}\ne = 17\nc = {pow(m, 17, n)}\n\nn = {n}\ne = 65537\nc = {pow(m, 65537, n)}\n")
    answers["c05_common_modulus"] = {"flag": flag}


def c06():
    import ecdsa
    flag = rflag("nonce")
    sk = ecdsa.SigningKey.generate(curve=ecdsa.SECP256k1, entropy=lambda n: bytes(R.randrange(256) for _ in range(n)))
    d = sk.privkey.secret_multiplier
    k = R.randrange(1, ecdsa.SECP256k1.order)
    m1, m2 = b"transfer 10 CFA to Alice", b"transfer 99999 CFA to Eve"
    sig1 = sk.sign(m1, hashfunc=hashlib.sha256, k=k)
    sig2 = sk.sign(m2, hashfunc=hashlib.sha256, k=k)
    r1, s1 = bytes_to_long(sig1[:32]), bytes_to_long(sig1[32:])
    r2, s2 = bytes_to_long(sig2[:32]), bytes_to_long(sig2[32:])
    assert r1 == r2
    key = hashlib.sha256(str(d).encode()).digest()[:16]
    enc = AES.new(key, AES.MODE_ECB).encrypt(pad(flag.encode(), 16))
    write("c06_ecdsa", "sigs.txt",
          f"curve = secp256k1, hash = sha256\nmsg1 = {m1.decode()}\nr = {r1}\ns1 = {s1}\n"
          f"msg2 = {m2.decode()}\nr = {r2}\ns2 = {s2}\n\n"
          f"enc_flag (AES-ECB, key = sha256(str(d))[:16]) = {enc.hex()}\n")
    answers["c06_ecdsa"] = {"flag": flag, "d": d}


def c07():
    flag = rflag("paddingoracle")
    key, iv = os.urandom(16), os.urandom(16)
    token = iv + AES.new(key, AES.MODE_CBC, iv).encrypt(pad(b"user=guest;flag=" + flag.encode(), 16))
    answers["c07_padding"] = {"flag": flag, "key": key.hex(), "token": token.hex()}
    write("c07_padding", "README.md",
          "Service : `python lab/servers.py padding --port 9002`.\n"
          "Il te donne un token chiffré AES-CBC (iv||ct) et te dit si un token a un padding valide.\n")


def c08():
    flag = rflag("lengthext")
    secret = "".join(R.choice(string.ascii_letters) for _ in range(R.randrange(8, 21)))
    msg = "user=guest&role=reader"
    answers["c08_hashext"] = {"flag": flag, "secret": secret, "msg": msg,
                              "mac": hashlib.sha1((secret + msg).encode()).hexdigest()}
    write("c08_hashext", "README.md",
          "Service : `python lab/servers.py hashext --port 9003`.\n"
          "Le serveur vérifie mac == sha1(secret || msg) puis donne le flag si `admin=1` est un champ du message.\n"
          "La longueur du secret est inconnue (entre 1 et 32).\n")


def c09():
    flag = rflag("dlog")
    small = [p for p in range(3, 3000) if isPrime(p)]
    while True:
        prod, fac = 2, []
        while prod.bit_length() < 255:
            q = R.choice(small)
            prod *= q
            fac.append(q)
        p = prod + 1
        if isPrime(p) and p.bit_length() >= 256:
            break
    g = 2
    a, b = R.randrange(2, p - 1), R.randrange(2, p - 1)
    A, B = pow(g, a, p), pow(g, b, p)
    shared = pow(B, a, p)
    key = hashlib.sha256(str(shared).encode()).digest()[:16]
    enc = AES.new(key, AES.MODE_ECB).encrypt(pad(flag.encode(), 16))
    write("c09_dh", "intercept.txt",
          f"p = {p}\ng = {g}\nA = {A}\nB = {B}\n"
          f"enc = {enc.hex()}   # AES-ECB, key = sha256(str(shared_secret))[:16]\n")
    answers["c09_dh"] = {"flag": flag}


def c10():
    flag = rflag("vigenere", letters_only=True)
    key = "".join(R.choice(string.ascii_lowercase) for _ in range(6))
    out, j = [], 0
    for ch in (TEXT * 2) + flag:
        if ch.isalpha():
            base = 65 if ch.isupper() else 97
            out.append(chr((ord(ch) - base + ord(key[j % 6]) - 97) % 26 + base))
            j += 1
        else:
            out.append(ch)
    write("c10_vigenere", "cipher.txt", "".join(out) + "\n")
    answers["c10_vigenere"] = {"flag": flag, "key": key}


def c11():
    """Wiener : d petit."""
    flag = rflag("wiener")
    while True:
        p, q = getPrime(512), getPrime(512)
        n, phi = p * q, (p - 1) * (q - 1)
        d = R.getrandbits(n.bit_length() // 4 - 6) | 1  # d < n^(1/4) / 3 : condition de Wiener
        try:
            e = inverse(d, phi)
            break
        except ValueError:
            continue
    c = pow(bytes_to_long(flag.encode()), e, n)
    write("c11_wiener", "params.txt", f"n = {n}\ne = {e}\nc = {c}\n")
    answers["c11_wiener"] = {"flag": flag}


def c12():
    """Håstad : même message, e=3, trois modules."""
    flag = rflag("hastad")
    m = bytes_to_long(flag.encode() + b" " * 60)  # m^3 > chaque n_i, mais < produit
    lines = []
    for _ in range(3):
        n = getPrime(512) * getPrime(512)
        lines.append(f"n = {n}\ne = 3\nc = {pow(m, 3, n)}\n")
    write("c12_hastad", "params.txt", "\n".join(lines))
    answers["c12_hastad"] = {"flag": flag}


def c13():
    """Fermat : p et q très proches."""
    flag = rflag("fermat")
    p = getPrime(1024)
    q = p + 2
    while not isPrime(q):
        q += 2
    n = p * q
    write("c13_fermat", "params.txt", f"n = {n}\ne = 65537\nc = {pow(bytes_to_long(flag.encode()), 65537, n)}\n")
    answers["c13_fermat"] = {"flag": flag}


def c14():
    """Encodages empilés."""
    import base64
    import zlib
    flag = rflag("layers")
    data = flag.encode()
    data = rot13(data.decode()).encode()
    data = data.hex().encode()
    data = base64.b32encode(data)
    data = base64.b64encode(zlib.compress(data))
    write("c14_layers", "mystery.txt", data.decode() + "\n")
    answers["c14_layers"] = {"flag": flag}


# ================================================================== REVERSE
def xorbytes(s: bytes, k: int) -> str:
    return ", ".join(hex(b ^ k) for b in s)


def r01():
    flag = rflag("strings")
    src = f'''#include <stdio.h>
#include <string.h>
int main(void) {{
    char buf[128];
    printf("Password: "); fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\\n")] = 0;
    if (strcmp(buf, "{flag}") == 0) puts("Correct!"); else puts("Wrong!");
    return 0;
}}
'''
    return "r01_strings", flag, src, ""


def r02():
    flag = rflag("upxptrace")
    k = R.randrange(1, 255)
    src = f'''#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
static unsigned char enc[] = {{ {xorbytes(flag.encode(), k)} }};
int main(void) {{
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) == -1) {{ puts("No debuggers allowed!"); return 1; }}
    char buf[128];
    printf("Key: "); fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\\n")] = 0;
    if (strlen(buf) != sizeof enc) {{ puts("Wrong!"); return 1; }}
    for (size_t i = 0; i < sizeof enc; i++) if ((unsigned char)(buf[i] ^ {k}) != enc[i]) {{ puts("Wrong!"); return 1; }}
    puts("Correct!");
    return 0;
}}
'''
    return "r02_upx_antidebug", flag, src, "upx"


def r04():
    flag = rflag("patch")
    k = R.randrange(1, 255)
    src = f'''#include <stdio.h>
#include <string.h>
#include <stdint.h>
static unsigned char enc[] = {{ {xorbytes(flag.encode(), k)} }};
/* vérification « asymétrique » : impossible à inverser raisonnablement -> patcher */
static int check_license(const char *s) {{
    uint64_t h = 0xcbf29ce484222325ULL;
    for (; *s; s++) {{ h ^= (unsigned char)*s; h *= 0x100000001b3ULL; }}
    return h == 0x1337deadbeefcafeULL;
}}
int main(void) {{
    char buf[128];
    printf("License key: "); fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\\n")] = 0;
    if (!check_license(buf)) {{ puts("Invalid license."); return 1; }}
    for (size_t i = 0; i < sizeof enc; i++) putchar(enc[i] ^ {k});
    putchar('\\n');
    return 0;
}}
'''
    return "r04_patch", flag, src, ""


def r07():
    flag = rflag("z3solver").encode()
    n = len(flag)
    conds = []
    for i in range(n):
        j = (i + 1) % n
        a, b, c = R.randrange(2, 40), R.randrange(1, 255), R.randrange(1, 7)
        val = ((flag[i] * a + (flag[j] << c)) ^ (flag[(i + 3) % n] * b)) & 0xFFFFFFFF
        conds.append(f"    if ((((unsigned)s[{i}] * {a}u + ((unsigned)s[{j}] << {c})) ^ ((unsigned)s[{(i + 3) % n}] * {b}u)) != {val}u) return 0;")
    body = "\n".join(conds)
    src = f'''#include <stdio.h>
#include <string.h>
static int check(const unsigned char *s) {{
    if (strlen((const char *)s) != {n}) return 0;
{body}
    return 1;
}}
int main(void) {{
    unsigned char buf[128];
    printf("Flag: "); fflush(stdout);
    if (!fgets((char *)buf, sizeof buf, stdin)) return 1;
    buf[strcspn((char *)buf, "\\n")] = 0;
    puts(check(buf) ? "Correct!" : "Wrong!");
    return 0;
}}
'''
    return "r07_z3", flag.decode(), src, "strip"


def r10():
    """Petite VM à pile : mêmes opcodes que toolkit/reverse/vm_template.py (pour s'entraîner)."""
    flag = rflag("vm").encode()
    code = []
    fail_patch = []
    for i, ch in enumerate(flag):
        k = R.randrange(1, 255)
        # LOADIN i ; PUSH k ; XOR ; PUSH (ch^k) ; CMP ; JNZ fail
        code += [0x05, i, 0x01, k, 0x04, 0x01, ch ^ k, 0x06, 0x07, 0x00]
        fail_patch.append(len(code) - 1)
    code += [0x01, 1, 0xFF]          # succès : PUSH 1 ; HALT
    fail = len(code)
    code += [0x01, 0, 0xFF]          # échec  : PUSH 0 ; HALT
    assert fail < 256, "bytecode trop long pour des sauts sur 1 octet"
    for p in fail_patch:
        code[p] = fail
    arr = ", ".join(hex(b) for b in code)
    src = f'''#include <stdio.h>
#include <string.h>
static const unsigned char code[] = {{ {arr} }};
static int run(const unsigned char *in, size_t len) {{
    unsigned char st[256]; int sp = 0; size_t pc = 0;
    if (len != {len(flag)}) return 0;
    for (;;) {{
        unsigned char op = code[pc++], x, y;
        switch (op) {{
        case 0x01: st[sp++] = code[pc++]; break;
        case 0x02: sp--; break;
        case 0x03: y = st[--sp]; x = st[--sp]; st[sp++] = x + y; break;
        case 0x04: y = st[--sp]; x = st[--sp]; st[sp++] = x ^ y; break;
        case 0x05: st[sp++] = in[code[pc++]]; break;
        case 0x06: y = st[--sp]; x = st[--sp]; st[sp++] = (x != y); break;
        case 0x07: x = code[pc++]; if (st[--sp]) pc = x; break;
        case 0x08: pc = code[pc]; break;
        case 0xff: return st[sp - 1];
        default: return 0;
        }}
    }}
}}
int main(void) {{
    char buf[128];
    printf("Input: "); fflush(stdout);
    if (!fgets(buf, sizeof buf, stdin)) return 1;
    buf[strcspn(buf, "\\n")] = 0;
    puts(run((unsigned char *)buf, strlen(buf)) ? "Correct!" : "Wrong!");
    return 0;
}}
'''
    return "r10_vm", flag.decode(), src, "strip"


def r03_pyc():
    flag = rflag("pyc").encode()
    k = [R.randrange(256) for _ in range(4)]
    enc = [b ^ k[i % 4] ^ (i * 7 & 0xFF) for i, b in enumerate(flag)]
    src = f'''import sys

K = {k}
E = {enc}


def check(s):
    b = s.encode()
    if len(b) != len(E):
        return False
    return all((c ^ K[i % 4] ^ (i * 7 & 0xFF)) == E[i] for i, c in enumerate(b))


if __name__ == "__main__":
    print("Correct!" if check(input("Flag: ")) else "Wrong!")
'''
    os.makedirs(SRC, exist_ok=True)
    sp = os.path.join(SRC, "r03_logic.py")
    open(sp, "w").write(src)
    d = wdir("r03_pyc")
    py_compile.compile(sp, cfile=os.path.join(d, "logic.pyc"))
    answers["r03_pyc"] = {"flag": flag.decode()}


def build_reverse():
    os.makedirs(SRC, exist_ok=True)
    lines = ["#!/usr/bin/env bash", "# Compile les challenges reverse (WSL/Kali : sudo apt install build-essential upx-ucl)",
             "set -e", 'cd "$(dirname "$0")"']
    for fn in (r01, r02, r04, r07, r10):
        name, flag, src, post = fn()
        open(os.path.join(SRC, name + ".c"), "w").write(src)
        wdir(name)
        lines.append(f"gcc -O1 -o challenges/{name}/chall .sources/{name}.c")
        if post == "strip":
            lines.append(f"strip challenges/{name}/chall")
        if post == "upx":
            lines.append(f"gcc -O1 -static -o challenges/{name}/chall .sources/{name}.c")
            lines.append(f"strip challenges/{name}/chall && upx -q -9 challenges/{name}/chall >/dev/null")
        answers[name] = {"flag": flag}
    lines.append('echo "[+] binaires compilés dans challenges/r*/chall"')
    with open(os.path.join(HERE, "build_reverse.sh"), "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


# ================================================================ ÉNONCÉS
# (titre, catégorie, points, difficulté, description, fichiers, comment interagir)
STATEMENTS = {
    "c01_rotten": ("Rotten Message", "Crypto", 50, "Facile",
                   "Un vieux message a été retrouvé dans les archives d'un général romain.\n"
                   "Les spécialistes disent que son auteur, un certain « Jules », n'avait pas confiance en ses messagers.\n"
                   "Le message semble avoir… mal vieilli.",
                   ["cipher.txt"], None),
    "c02_xor": ("Ou Exclusif", "Crypto", 150, "Moyen",
                "Un développeur pressé a « chiffré » un long document texte avec une clé secrète courte,\n"
                "répétée autant de fois que nécessaire. Il affirme que sans la clé, personne ne pourra le lire.\n"
                "La clé fait moins de 16 octets.",
                ["cipher.bin"], None),
    "c03_rsa_e3": ("Trois Petits Chats", "Crypto", 150, "Moyen",
                   "Pour accélérer son serveur, l'administrateur a choisi le plus petit exposant public possible.\n"
                   "Il chiffre les messages directement, « sans fioritures ».",
                   ["params.txt"], None),
    "c04_ecb": ("Pingouin Bavard", "Crypto", 300, "Difficile",
                "Un service de chiffrement « gratuit » chiffre tout ce que vous lui envoyez… puis ajoute un petit\n"
                "secret à la fin avant de chiffrer, par habitude. Il utilise AES, donc c'est forcément sûr ?",
                [], "Lancer le service : `python lab/servers.py ecb --port 9001` puis s'y connecter : `nc 127.0.0.1 9001`.\n"
                    "Envoyez des données en hexadécimal."),
    "c05_common_modulus": ("Clé Partagée", "Crypto", 300, "Difficile",
                           "Pour économiser des calculs, la DSI a généré une seule paire de premiers et a distribué\n"
                           "plusieurs exposants publics. Le même message secret a été envoyé deux fois.",
                           ["params.txt"], None),
    "c06_ecdsa": ("Signature Paresseuse", "Crypto", 500, "Extrêmement difficile",
                  "Une banque signe ses ordres de virement avec ECDSA sur secp256k1.\n"
                  "Nous avons intercepté deux ordres signés. Le flag est chiffré avec une clé dérivée de la clé privée de la banque.",
                  ["sigs.txt"], None),
    "c07_padding": ("Cookie Indiscret", "Crypto", 300, "Difficile",
                    "Un service distribue des jetons d'authentification chiffrés en AES-CBC.\n"
                    "Il a aussi un point de vérification qui vous dit gentiment si un jeton est « bien formé ».",
                    [], "Lancer : `python lab/servers.py padding --port 9002` puis `nc 127.0.0.1 9002`."),
    "c08_hashext": ("Admin d'un Jour", "Crypto", 300, "Difficile",
                    "Un service authentifie ses requêtes avec une signature maison : sha1(secret || message).\n"
                    "Vous possédez une requête valide d'un simple lecteur. Devenez administrateur.\n"
                    "La longueur du secret est inconnue (entre 1 et 32 caractères).",
                    [], "Lancer : `python lab/servers.py hashext --port 9003` puis `nc 127.0.0.1 9003`."),
    "c09_dh": ("Poignée de Main Fragile", "Crypto", 300, "Difficile",
               "Deux agents ont établi une clé commune par Diffie-Hellman, avec un nombre premier de 256 bits\n"
               "« choisi avec soin ». Nous avons intercepté l'échange et le message chiffré qui a suivi.",
               ["intercept.txt"], None),
    "c10_vigenere": ("Le Chiffre Indéchiffrable", "Crypto", 100, "Facile",
                     "Au XVIe siècle, ce chiffre était réputé indéchiffrable. Un long texte a été chiffré avec une clé\n"
                     "inconnue. Le flag se trouve à la fin du texte.",
                     ["cipher.txt"], None),
    "c11_wiener": ("Exposant Géant", "Crypto", 300, "Difficile",
                   "Pour que le déchiffrement soit ultra-rapide sur sa carte à puce, le concepteur a choisi un exposant\n"
                   "privé très court. Remarquez-vous quelque chose d'étrange dans l'exposant public ?",
                   ["params.txt"], None),
    "c12_hastad": ("Diffusion Générale", "Crypto", 300, "Difficile",
                   "Le même communiqué confidentiel a été envoyé à trois ambassades, chacune avec sa propre clé RSA.\n"
                   "Toutes utilisent le même petit exposant public.",
                   ["params.txt"], None),
    "c13_fermat": ("Jumeaux Premiers", "Crypto", 200, "Moyen",
                   "Le générateur de clés prend un nombre premier p, puis cherche « le premier suivant » pour q.\n"
                   "Pratique et rapide !",
                   ["params.txt"], None),
    "c14_layers": ("Oignon", "Crypto", 100, "Facile",
                   "Ce message a été protégé par plusieurs couches successives. Épluchez-les une à une.",
                   ["mystery.txt"], None),
    "r01_strings": ("Mot de Passe Oublié", "Reverse", 50, "Facile",
                    "Ce programme demande un mot de passe. Son développeur l'a perdu… mais pas le programme.",
                    ["chall"], "Compiler d'abord : `bash lab/build_reverse.sh`. Lancer : `./chall`."),
    "r02_upx_antidebug": ("Poupée Russe", "Reverse", 200, "Moyen",
                          "Ce programme est anormalement compact, et il refuse de parler quand on l'observe de trop près.",
                          ["chall"], "Compiler d'abord : `bash lab/build_reverse.sh`. Lancer : `./chall`."),
    "r03_pyc": ("Serpent Compilé", "Reverse", 150, "Moyen",
                "Le script source a été supprimé ; il ne reste que sa version compilée.",
                ["logic.pyc"], "Le fichier a été compilé avec la version de Python de ton WSL (3.10)."),
    "r04_patch": ("Licence Introuvable", "Reverse", 200, "Moyen",
                  "Ce logiciel affiche le flag aux clients ayant une licence valide. Le générateur de licences n'a\n"
                  "jamais été publié, et la vérification semble impossible à inverser.",
                  ["chall"], "Compiler d'abord : `bash lab/build_reverse.sh`."),
    "r07_z3": ("Système d'Équations", "Reverse", 300, "Difficile",
               "Ce binaire strippé vérifie le flag avec une série d'équations sur ses caractères.\n"
               "Les résoudre à la main serait… long.",
               ["chall"], "Compiler d'abord : `bash lab/build_reverse.sh`."),
    "r10_vm": ("Machine dans la Machine", "Reverse", 500, "Extrêmement difficile",
               "Ce programme n'exécute pas votre entrée directement : il fait tourner son propre petit processeur.",
               ["chall"], "Compiler d'abord : `bash lab/build_reverse.sh`."),
}


def write_statements():
    index = ["# Lab CongoCTF — liste des challenges", "",
             "| Dossier | Titre | Catégorie | Points | Difficulté |", "|---|---|---|---|---|"]
    for name, (title, cat, pts, diff, desc, files, how) in STATEMENTS.items():
        if not os.path.isdir(os.path.join(OUT, name)):
            continue
        lines = [f"# {title}", "",
                 f"**Catégorie :** {cat}  |  **Points :** {pts}  |  **Difficulté :** {diff}", "",
                 "## Énoncé", "", desc.replace("\n", "  \n"), ""]
        if files:
            lines += ["## Fichiers fournis", ""] + [f"- `{f}`" for f in files] + [""]
        if how:
            lines += ["## Accès", "", how, ""]
        lines += ["## Format du flag", "", "`CONGO{...}` — 10 tentatives maximum (simule la finale : vérifie avant de « soumettre »).", "",
                  "## Soumettre", "", f"Depuis la racine du dépôt : `python lab/submit.py {name} \"CONGO{{...}}\"`", ""]
        with open(os.path.join(OUT, name, "README.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        index.append(f"| `{name}` | {title} | {cat} | {pts} | {diff} |")
    index += ["", "Ordre conseillé : c01 → c14 → c10 → c02 → c03 → c13 → c05 → c12 → c11 → c09 → c04 → c07 → c08 → c06,",
              "puis r01 → r03 → r02 → r04 → r07 → r10.", "",
              "Soumettre un flag : `python lab/submit.py c01 \"CONGO{...}\"`  —  score : `python lab/submit.py --score`", ""]
    with open(os.path.join(OUT, "README.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(index))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int)
    a = ap.parse_args()
    if a.seed is not None:
        R.seed(a.seed)
    # On vide le lab sans supprimer les dossiers eux-mêmes : un terminal ouvert dans
    # challenges/c01_rotten (cas fréquent sous WSL/Windows) bloquerait leur suppression.
    os.makedirs(OUT, exist_ok=True)
    for root, dirs, files in os.walk(OUT, topdown=False):
        for f in files:
            os.remove(os.path.join(root, f))
        for d in dirs:
            shutil.rmtree(os.path.join(root, d), ignore_errors=True)
    for fn in (c01, c02, c03, c04, c05, c06, c07, c08, c09, c10, c11, c12, c13, c14):
        fn()
        print(f"[+] {fn.__name__}")
    r03_pyc()
    build_reverse()
    write_statements()
    with open(os.path.join(OUT, ".answers.json"), "w") as f:
        json.dump(answers, f, indent=1)
    print(f"[+] {len(answers)} challenges dans {OUT}")
    print("[i] reverse : bash build_reverse.sh   |   services : python servers.py ecb|padding|hashext")


if __name__ == "__main__":
    main()
