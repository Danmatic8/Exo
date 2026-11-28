#!/usr/bin/env python3
"""Template Unicorn — exécuter UNE fonction d'un binaire sans le lancer (ni ses anti-debug).

Cas d'usage : une fonction decrypt(buf) ou keygen(x) isolée, dont on veut le résultat
pour toutes les entrées (bruteforce), ou un code obfusqué qu'on veut tracer instruction par instruction.

    pip install unicorn capstone
    python unicorn_template.py chall

À remplir depuis Ghidra : FUNC_START, FUNC_END (adresse du RET), arguments (rdi, rsi, ...).
Limite : si la fonction appelle la libc (printf, malloc...), il faut hooker ces adresses (voir hook_code).
"""
import struct
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs
from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RDI, UC_X86_REG_RIP, UC_X86_REG_RSI, UC_X86_REG_RSP

BIN = sys.argv[1] if len(sys.argv) > 1 else "chall"
BASE = 0x400000          # base de chargement (non-PIE) ; PIE : choisir 0x555555554000
FUNC_START = 0x401136    # <-- adresse de la fonction
FUNC_END = 0x4011A0      # <-- adresse du `ret` final
TRACE = False

data = open(BIN, "rb").read()
mu = Uc(UC_ARCH_X86, UC_MODE_64)

# Chargement des segments PT_LOAD d'un ELF64
phoff, = struct.unpack_from("<Q", data, 0x20)
phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
is_pie = struct.unpack_from("<H", data, 0x10)[0] == 3
load_bias = BASE if is_pie else 0
for i in range(phnum):
    ptype, _, off, vaddr, _, filesz, memsz = struct.unpack_from("<IIQQQQQ", data, phoff + i * phentsize)
    if ptype != 1:
        continue
    start = (vaddr + load_bias) & ~0xFFF
    end = (vaddr + load_bias + memsz + 0xFFF) & ~0xFFF
    try:
        mu.mem_map(start, end - start)
    except Exception:
        pass  # chevauchement : déjà mappé
    mu.mem_write(vaddr + load_bias, data[off:off + filesz])

STACK, BUF = 0x7FF00000, 0x10000000
mu.mem_map(STACK - 0x100000, 0x100000)
mu.mem_map(BUF, 0x10000)
mu.reg_write(UC_X86_REG_RSP, STACK - 0x1000)

md = Cs(CS_ARCH_X86, CS_MODE_64)


def hook_code(uc, addr, size, _):
    if TRACE:
        ins = next(md.disasm(bytes(uc.mem_read(addr, size)), addr))
        print(f"{addr:#x}: {ins.mnemonic} {ins.op_str}")
    # exemple : sauter un appel libc (call puts) -> on avance RIP
    # if addr == 0x401150: uc.reg_write(UC_X86_REG_RIP, addr + size)


mu.hook_add(UC_HOOK_CODE, hook_code)


def call(arg_bytes: bytes) -> bytes:
    mu.mem_write(BUF, arg_bytes.ljust(256, b"\x00"))
    mu.reg_write(UC_X86_REG_RDI, BUF)
    mu.reg_write(UC_X86_REG_RSI, len(arg_bytes))
    mu.emu_start(FUNC_START + load_bias, FUNC_END + load_bias)
    print("rax =", hex(mu.reg_read(UC_X86_REG_RAX)))
    return bytes(mu.mem_read(BUF, 256))


if __name__ == "__main__":
    out = call(b"CONGO{AAAAAAAAAAAAAAAA}")
    print(out)
