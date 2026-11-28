# Fiche reverse 01 — x86-64 et ELF : les fondamentaux

## Pourquoi c'est la base de tout
Ghidra propose un pseudo-C, mais il **se trompe** : types, signes, tableaux. Le jury apprécie qu'on cite **l'instruction**
qui fait la décision (« le `jnz` à 0x1234 saute vers "Wrong" »). Il faut savoir lire ces ~15 instructions.

## Registres (64 bits → 32 → 16 → 8)
`rax→eax→ax→al`, `rdi`, `rsi`, `rdx`, `rcx`, `r8`–`r15`, `rsp` (sommet de pile), `rbp` (base de frame), `rip` (instruction courante).
Écrire dans `eax` met à zéro les 32 bits hauts de `rax` (piège classique).

## Convention d'appel System V (Linux x86-64) — à connaître par cœur
- Arguments : **rdi, rsi, rdx, rcx, r8, r9**, puis la pile. Retour : **rax**.
- Windows x64 : **rcx, rdx, r8, r9**. 32 bits (cdecl) : tout passe par la pile.
- **Application :** un breakpoint sur `strcmp` puis `x/s $rdi` et `x/s $rsi` affiche les deux chaînes comparées.

## Instructions essentielles
| Instruction | Effet | À retenir |
|---|---|---|
| `mov a, b` | a ← b | `mov eax, [rbp-0x14]` lit une variable locale |
| `lea a, [b]` | a ← adresse | souvent un simple calcul : `lea eax, [rdi+rdi*2]` = 3·rdi |
| `add/sub/imul/xor/and/or/shl/shr/sar` | arithmétique | `xor eax, eax` = mise à zéro ; `sar` est signé, `shr` non signé |
| `cmp a, b` | calcule a − b, met les flags | ne modifie pas a |
| `test a, a` | a & a, met les flags | `test eax, eax ; jz` = « si eax == 0 » |
| `jz/je` (74) | saute si ZF = 1 (égal) | |
| `jnz/jne` (75) | saute si ZF = 0 | **74 ↔ 75 = le patch le plus célèbre** |
| `jl/jg` vs `jb/ja` | signé vs non signé | indique le type de la variable |
| `call f` / `ret` | appel / retour | valeur de retour dans eax |
| `movzx` / `movsx` | extension non signée / signée | indique `unsigned char` ou `char` (important pour Z3) |

## ELF : ce qu'il faut savoir dire
- **Sections** : `.text` (code), `.rodata` (constantes : chaînes, tables), `.data`/`.bss` (variables globales).
- **Strippé** : la table des symboles a été retirée, donc plus de noms de fonctions. On part des **chaînes** et des **appels à la libc**.
- **PIE** : le binaire est chargé à une adresse aléatoire. Ghidra affiche une base fictive (0x100000), gdb la vraie (0x5555…).
  L'**offset** reste identique : adresse_réelle = base + (adresse_Ghidra − base_Ghidra).
- **PLT/GOT** : appels vers la libc dynamique. C'est pour ça que `ltrace` ou `LD_PRELOAD` peuvent intercepter `strcmp`.
- **Statique** : la libc est incluse, donc `ltrace` et `LD_PRELOAD` ne marchent plus. Il faut passer par gdb ou Frida.

## Le pattern du « crackme » à reconnaître en 10 secondes
```
call   strcmp            ; ou memcmp / une fonction check
test   eax, eax
jne    .wrong            ; 75 xx
lea    rdi, [rip+"Correct!"]
call   puts
```

## Auto-test
1. Dans quels registres sont les 3 premiers arguments d'une fonction Linux 64 bits ?
2. Que fait `test eax, eax ; jz label` ?
3. Pourquoi `ltrace` ne montre-t-il rien sur un binaire statique ?
4. Une adresse Ghidra 0x101189 avec une base Ghidra 0x100000 : quelle adresse dans gdb si la base est 0x555555554000 ?
