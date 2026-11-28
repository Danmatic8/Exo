# Fiche reverse 03 — Patching, packing, anti-debug

## Patching
- **Quand ?** Quand la vérification est **non inversible** (hash, signature) **et** que le flag est produit **indépendamment**
  de l'entrée (déchiffré depuis une constante). Si le flag dépend de l'entrée, un patch affiche « Correct » mais pas le flag.
  **Dis-le au jury** : c'est exactement le raisonnement qu'il attend.
- Opcodes : `74 xx` (JZ) ↔ `75 xx` (JNZ), `EB xx` (JMP inconditionnel), `90` (NOP), `0F 84`/`0F 85` (JZ/JNZ longs).
- Offset fichier ≠ adresse virtuelle : on convertit via les segments (`patch.py --vaddr` le fait).

## Packing (UPX)
- Un packer compresse le code. Au lancement, un *stub* le décompresse en mémoire puis saute au vrai point d'entrée (OEP).
- Signes : entropie > 7, très peu d'imports, chaînes `UPX!`, `UPX0`, `UPX1`.
- `upx -d` fonctionne si les marqueurs sont intacts. Si l'auteur les a modifiés, on les restaure, ou on fait un **dump mémoire** après décompression (breakpoint, puis `dump memory`).

## Anti-debug ptrace
- `ptrace(PTRACE_TRACEME)` : un processus ne peut avoir **qu'un seul traceur**. Sous gdb, il en a déjà un, donc l'appel renvoie −1 et le programme se ferme.
- 3 contournements (en citer plusieurs impressionne) :
  1. **LD_PRELOAD** d'un faux `ptrace` qui renvoie 0 (seulement pour un binaire dynamique).
  2. **Patch** du saut qui suit l'appel.
  3. **gdb** : `catch syscall ptrace`, puis on met `$rax = 0` au retour (fonctionne même pour un binaire statique ou un syscall direct).
- Autres anti-debug : `TracerPid` dans `/proc/self/status`, mesures de temps (`rdtsc`), checksum du code (repère les breakpoints logiciels `0xCC`).

## Auto-test
1. Dans quel cas un patch ne suffit-il **pas** à obtenir le flag ?
2. Pourquoi `PTRACE_TRACEME` échoue-t-il sous gdb ?
3. Pourquoi LD_PRELOAD est-il inefficace sur un binaire statique ?
