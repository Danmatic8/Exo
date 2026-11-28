#!/usr/bin/env python3
"""Template « VM custom » : désassembleur + émulateur Python pour un bytecode maison.

Méthode experte (ne PAS tout reverser à la main) :
 1. Ghidra : trouver la boucle de dispatch  `while(1){ op = code[pc]; switch(op) {...} }`
    -> noter : où est le bytecode (.rodata/.data), taille de chaque instruction, registres/pile.
 2. Pour chaque `case`, écrire UNE ligne dans OPS ci-dessous (mnémonique + nb d'opérandes + effet).
 3. Désassembler tout le bytecode -> lire le « programme » de la VM (souvent 30-200 instructions).
 4. Le programme vérifie l'entrée : soit on l'inverse à la main, soit on rejoue l'émulateur
    en mode SYMBOLIQUE (remplacer les octets d'entrée par des BitVec Z3 -> contraintes -> flag).
 5. Opcodes chiffrés : déchiffrer d'abord le bytecode (souvent XOR avec une clé/pc).

Extraction du bytecode depuis le binaire :
    data = open("chall","rb").read(); code = data[OFF:OFF+SIZE]   (OFF : offset fichier, cf. patch.py --vaddr)
"""
from __future__ import annotations

import sys

CODE = bytes.fromhex("")      # <-- bytecode extrait
INPUT = b"CONGO{test}"        # <-- entrée de test

# opcode : (mnémonique, nb_octets_opérandes)
OPS = {
    0x01: ("PUSH", 1),
    0x02: ("POP", 0),
    0x03: ("ADD", 0),
    0x04: ("XOR", 0),
    0x05: ("LOADIN", 1),   # pousse INPUT[imm]
    0x06: ("CMP", 0),
    0x07: ("JNZ", 1),
    0x08: ("JMP", 1),
    0xFF: ("HALT", 0),
}


def disasm(code: bytes):
    pc = 0
    while pc < len(code):
        op = code[pc]
        name, n = OPS.get(op, (f"??{op:02x}", 0))
        args = list(code[pc + 1:pc + 1 + n])
        print(f"{pc:04x}: {name:<7} {' '.join(hex(x) for x in args)}")
        pc += 1 + n


def run(code: bytes, inp, trace=True, symbolic=False):
    """Émulateur. Avec symbolic=True, `inp` est une liste de BitVec Z3 : on collecte les contraintes."""
    stack, pc, constraints, steps = [], 0, [], 0
    while pc < len(code) and steps < 1_000_000:
        steps += 1
        op = code[pc]
        name, n = OPS.get(op, ("??", 0))
        a = code[pc + 1:pc + 1 + n]
        if trace and not symbolic:
            print(f"{pc:04x} {name:<7} {list(a)} stack={stack[-6:]}")
        pc += 1 + n
        if name == "PUSH":
            stack.append(a[0])
        elif name == "POP":
            stack.pop()
        elif name == "ADD":
            y, x = stack.pop(), stack.pop()
            stack.append((x + y) & 0xFF)
        elif name == "XOR":
            y, x = stack.pop(), stack.pop()
            stack.append(x ^ y)
        elif name == "LOADIN":
            stack.append(inp[a[0]])
        elif name == "CMP":
            y, x = stack.pop(), stack.pop()
            if symbolic:
                constraints.append(x == y)   # on suppose que le chemin « succès » est égal
                stack.append(0)
            else:
                stack.append(0 if x == y else 1)
        elif name == "JNZ":
            if stack.pop() != 0:
                pc = a[0]
        elif name == "JMP":
            pc = a[0]
        elif name == "HALT":
            break
        else:
            sys.exit(f"opcode inconnu {op:#x} à {pc - 1 - n:#x} : l'ajouter dans OPS")
    return stack, constraints


if __name__ == "__main__":
    if not CODE:
        print(__doc__)
        sys.exit()
    disasm(CODE)
    run(CODE, INPUT)
    # --- mode symbolique
    # from z3 import BitVec, Solver
    # x = [BitVec(f"x{i}", 8) for i in range(len(INPUT))]
    # _, cons = run(CODE, x, symbolic=True)
    # s = Solver(); s.add(*cons); s.check(); m = s.model(); print(bytes(m[v].as_long() for v in x))
