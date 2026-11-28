#!/usr/bin/env python3
"""Template Z3 — quand le binaire vérifie le mot de passe par des équations.

Méthode (5 min) :
 1. Ghidra : copie le pseudo-code de la fonction de vérification.
 2. Traduis CHAQUE condition `if (expr != val) fail;` en `s.add(expr == val)`.
 3. ATTENTION aux types : char signé/non signé, débordement 32 bits, décalages.
    -> on modélise chaque caractère en BitVec 8 puis ZeroExt/SignExt vers 32 bits
       pour reproduire EXACTEMENT l'arithmétique C (les int C débordent modulo 2^32).
 4. Contraintes « gratuites » : préfixe CONGO{, suffixe }, caractères imprimables.
 5. Si plusieurs solutions : ajouter des contraintes (charset) ou énumérer (voir bas).
"""
from z3 import And, BitVec, Or, Solver, ZeroExt, sat  # noqa: F401

LEN = 24                       # <-- longueur attendue (souvent un strlen(...) == N dans le binaire)
s = Solver()
f = [BitVec(f"c{i}", 8) for i in range(LEN)]
w = [ZeroExt(24, c) for c in f]  # version 32 bits non signée (utiliser SignExt si `char` signé)

# --- contraintes de format
for i, ch in enumerate(b"CONGO{"):
    s.add(f[i] == ch)
s.add(f[LEN - 1] == ord("}"))
for c in f:
    s.add(c >= 0x20, c <= 0x7E)

# --- contraintes copiées depuis Ghidra (EXEMPLES, à remplacer)
# s.add(w[6] * 3 + w[7] == 0x1A4)
# s.add(w[8] ^ w[9] == 0x2A)
# s.add((w[10] << 2) - w[11] == 0x15C)
# s.add(w[12] + w[13] * w[14] == 0x2B5B)

if s.check() == sat:
    m = s.model()
    sol = bytes(m[c].as_long() for c in f)
    print(sol.decode())
    # --- énumération des autres solutions (si le flag n'est pas unique)
    # s.add(Or([c != m[c] for c in f])); puis re-check
else:
    print("UNSAT : une contrainte est mal recopiée (vérifier signé/non signé et la taille des types)")
