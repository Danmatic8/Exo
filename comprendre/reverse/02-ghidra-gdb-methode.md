# Fiche reverse 02 — Méthode Ghidra et gdb

## Analyse statique vs dynamique (à savoir justifier)
- **Statique** (Ghidra, strings) : on lit le code sans l'exécuter. On voit **toute** la logique, mais l'obfuscation et le chiffrement gênent.
- **Dynamique** (gdb, ltrace, Frida) : on observe une exécution réelle. Les valeurs sont concrètes et les données déchiffrées visibles, mais on ne voit qu'un chemin.
- **Expert = alterner** : la statique pour savoir *où* regarder, la dynamique pour *voir les valeurs*.
  **Phrase jury :** « Nous avons localisé la routine en statique, puis confirmé les valeurs intermédiaires en dynamique. »

## Ghidra en 6 gestes
1. Window → *Defined Strings* → « Correct » / « Wrong » / « flag ».
2. Clic droit → *References* → la fonction qui utilise la chaîne, c'est la routine de vérification.
3. **Renommer** (`L`) : `param_1` → `input`, `local_28` → `key`. Le pseudo-code devient lisible.
4. **Retyper** (`Ctrl+L`) : `undefined8` → `char[32]`. Ghidra réécrit alors les accès en `input[i]`.
5. Constantes magiques : sélectionne-les et cherche-les. `0x9E3779B9` = TEA, `63 7C 77 7B` = S-box AES, `0x67452301` = MD5/SHA1. **Identifier un algorithme standard évite de le reverser.**
6. Commentaires (`;`) : ils serviront mot pour mot au write-up.

## gdb (avec pwndbg ou gef)
| Besoin | Commande |
|---|---|
| démarrer et s'arrêter tout de suite (PIE résolu) | `starti` |
| breakpoint sur une fonction de la libc | `b strcmp` |
| breakpoint à un offset avec PIE | `b *($base + 0x1189)` (pwndbg : `brva 0x1189`) |
| lire une chaîne / des octets | `x/s $rdi` · `x/32bx $rsi` |
| modifier un registre (forcer le résultat) | `set $rax = 0` |
| avancer d'une instruction / sortir de la fonction | `ni` · `si` · `finish` |
| entrée depuis un fichier | `r < in.txt` |

## ltrace / strace : ce qu'ils font vraiment
- `ltrace` intercepte les **appels de bibliothèque** via la PLT, donc il affiche les arguments de `strcmp(input, "secret")`.
- `strace` intercepte les **appels système** (`open`, `read`, `ptrace`…) au niveau du noyau.
- **Phrase jury :** « Le binaire compare l'entrée avec la libc `strcmp` : `ltrace` révèle directement l'argument attendu. Pour l'empêcher, le développeur aurait dû comparer un hash ou effectuer une comparaison maison. »

## Auto-test
1. Pourquoi renommer et retyper change-t-il autant la lisibilité ?
2. Quand préférer la dynamique à la statique ?
3. Comment poser un breakpoint dans un binaire PIE à un offset vu dans Ghidra ?
