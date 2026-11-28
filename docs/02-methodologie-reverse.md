# 02 — Méthodologie Reverse Engineering : arbre de décision

## A. Les 5 premières minutes (toujours dans cet ordre)

```bash
triage chall                      # type, packer, flag en clair, checklist
file chall; checksec --file=chall # stripped ? PIE ? statique ?
strings -n 6 chall | grep -iE "congo|flag|correct|wrong|pass|key"
ltrace ./chall <<< "AAAA"         # strcmp/memcmp en clair = flag gratuit dans 30 % des cas faciles
strace -f ./chall <<< "AAAA" 2>&1 | tail -30
```

Si `ltrace` affiche `strcmp("AAAA", "CONGO{...}")`, c'est fini.
Sinon, sur un binaire dynamique : `LD_PRELOAD=./hook.so` (compilé depuis `toolkit/reverse/ptrace_hook.c`) affiche aussi les `strcmp`/`memcmp`.

## B. Par type de fichier

| Type | Outil principal | Piège classique |
|---|---|---|
| ELF C/C++ | Ghidra → `main` → fonction de check | stripped : partir des strings « Correct/Wrong », puis Xrefs |
| ELF Go | Ghidra 11+ ou GoReSym + Ghidra | strings non null-terminées (pointeur + longueur) ; logique dans `main.main` |
| ELF Rust | Ghidra, chercher `<crate>::main` | beaucoup de code de bibliothèque, ignore `core::`, `alloc::` |
| UPX | `upx -d` | en-tête `UPX!` altéré → remettre les octets `UPX!` puis `upx -d` |
| .NET | dnSpy / ILSpy | obfuscation ConfuserEx → `de4dot` |
| APK | jadx-gui | logique dans une lib native `lib/*.so` → Ghidra ; ressources dans `strings.xml` |
| .pyc | pycdc (3.9+), uncompyle6 (≤3.8) | il faut la même version de Python pour `marshal`/`dis` |
| PyInstaller | pyinstxtractor → pycdc | le `.pyc` principal a parfois un en-tête manquant → le recopier depuis un autre `.pyc` |
| Java .class/.jar | jadx / CFR / Recaf | — |
| Bytecode maison / VM | `vm_template.py` | ne pas reverser opcode par opcode à la main : écrire le désassembleur |

## C. Une fois la fonction de vérification trouvée

```
La vérification est...
├── une comparaison directe avec une constante  -> lire la constante (gdb : break sur la comparaison)
├── transformation INVERSIBLE (xor, add, rot, permutation) -> écrire l'inverse en Python
├── équations sur les caractères               -> Z3 (toolkit/reverse/z3_template.py)
├── chemin succès/échec, logique tordue        -> angr (toolkit/reverse/angr_template.py)
├── hash non inversible (licence asymétrique)  -> PATCH (toolkit/reverse/patch.py) : le flag est ailleurs
├── flag calculé en mémoire puis effacé        -> gdb breakpoint / Frida onLeave (frida_hook.js)
├── fonction isolée à appeler en boucle        -> Unicorn (unicorn_template.py) ou gdb `call`
└── vérification octet par octet avec early-exit -> side channel : compter les instructions (perf/valgrind) par caractère
```

## D. Ghidra : routine efficace

1. Analyse auto avec les options par défaut (pour Go, laisse l'analyseur Golang activé).
2. `Search → For Strings` → « Correct » → double-clic → `Show References` → fonction de check.
3. Renomme (`L`) les variables, retype (`Ctrl+L`) les buffers en `char[64]`, puis `Edit → Equate` sur les constantes.
4. Repère les constantes magiques : `0x67452301` (MD5/SHA1), `0x9E3779B9` (TEA/XTEA), la S-box `63 7c 77 7b` (AES), `0x6a09e667` (SHA256) et les tables CRC32. Une constante connue identifie l'algorithme : il n'y a pas besoin de le reverser.
5. Copie le pseudo-code dans `solve.py` et traduis-le ligne à ligne.

## E. gdb (pwndbg/gef) : commandes de survie

```
gdb ./chall
starti                       # s'arrête à la 1re instruction (PIE résolu)
info functions / i func check
b *main+123   |  b strcmp    |  b *0x555555555234
r < input.txt                # entrée depuis un fichier
x/s $rdi    x/32bx $rsi    tele $rsp 20 (pwndbg)
set $rax = 0                 # forcer un retour
set {char}0x... = 0x75       # patch mémoire à chaud
finish / ni / si / c
catch syscall ptrace         # neutraliser un anti-debug par syscall direct
```

## F. Anti-debug et obfuscation : contre-mesures

| Technique | Contre-mesure |
|---|---|
| `ptrace(PTRACE_TRACEME)` | `LD_PRELOAD` hook, ou patch du `jne` qui suit, ou `catch syscall` dans gdb |
| lecture de `/proc/self/status` (TracerPid) | hook `fopen` (déjà dans `ptrace_hook.c`) |
| chronométrage (`rdtsc`, `clock_gettime`) | patch, ou hook du temps |
| `IsDebuggerPresent` (Windows) | x64dbg + ScyllaHide |
| auto-modification / déchiffrement de code | laisser tourner, puis dump mémoire (gdb `dump memory`) après le déchiffrement |
| strings chiffrées | breakpoint après la routine de déchiffrement, ou Frida `onLeave` |
| control-flow flattening | angr / exécution symbolique, ou trace dynamique et comparaison de deux exécutions |

## G. Python bytecode : précisions

```bash
xxd logic.pyc | head -1        # 2 premiers octets = magic -> version (triage le fait)
pycdc logic.pyc                # 3.9 à 3.12, résultat parfois partiel
pycdas logic.pyc               # désassemblage, toujours complet
python3.X -c "import dis, marshal; dis.dis(marshal.loads(open('logic.pyc','rb').read()[16:]))"
```
