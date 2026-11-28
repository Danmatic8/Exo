#!/usr/bin/env python3
"""Template angr — exécution symbolique : « trouve l'entrée qui mène à "Correct" ».

Souvent plus rapide que Z3 manuel quand la vérification est un enchevêtrement de if.
Installation (venv séparé conseillé, angr est lourd) : pip install angr

    python angr_template.py ./binaire

À adapter :
  * FIND / AVOID : adresses (Ghidra) ou chaînes affichées en cas de succès/échec
  * entrée par argv au lieu de stdin -> voir ARGV ci-dessous
  * PIE : angr charge à 0x400000 par défaut -> adresse = 0x400000 + offset Ghidra (si base Ghidra 0x100000, soustraire)
Limites : explosion de chemins sur boucles/hash -> ajouter des hooks ou passer à Z3.
"""
import sys

import angr
import claripy

BIN = sys.argv[1] if len(sys.argv) > 1 else "./chall"
FLAG_LEN = 32
FIND = b"Correct"      # ou une adresse : 0x401337
AVOID = b"Wrong"       # ou une adresse : 0x401400
USE_ARGV = False

p = angr.Project(BIN, auto_load_libs=False)
chars = [claripy.BVS(f"c{i}", 8) for i in range(FLAG_LEN)]
flag = claripy.Concat(*chars + [claripy.BVV(b"\n")])

if USE_ARGV:
    st = p.factory.full_init_state(args=[BIN, claripy.Concat(*chars)],
                                   add_options=angr.options.unicorn)
else:
    st = p.factory.full_init_state(stdin=angr.SimFileStream(name="stdin", content=flag, has_end=False),
                                   add_options=angr.options.unicorn)
for i, c in enumerate(chars):
    st.solver.add(c >= 0x20, c <= 0x7E)
for i, ch in enumerate(b"CONGO{"):
    st.solver.add(chars[i] == ch)

sm = p.factory.simulation_manager(st)


def cond(x):
    return (lambda s: x in s.posix.dumps(1)) if isinstance(x, bytes) else x


sm.explore(find=cond(FIND), avoid=cond(AVOID))
if sm.found:
    s = sm.found[0]
    print(s.solver.eval(claripy.Concat(*chars), cast_to=bytes))
else:
    print("pas trouvé :", sm)
