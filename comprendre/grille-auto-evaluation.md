# Grille d'auto-évaluation

Niveaux : **0** inconnu · **1** je reconnais et j'utilise l'outil · **2** j'explique sans notes · **3** je refais à la main et j'adapte.
La colonne « Preuve » est obligatoire : un niveau sans preuve n'est pas validé.
Mets à jour chaque soir (5 min). Objectif au 07/12 : 2 partout, 3 sur les lignes ★.

## Cryptographie

| Notion | Fiche | Niveau | Date | Preuve (challenge résolu, entrée de journal, script) |
|---|---|---|---|---|
| César / ROT / Atbash | crypto/02 | 0 | | |
| Vigenère : IC + Kasiski | crypto/02 | 0 | | |
| XOR un octet + clé répétée (Hamming) | crypto/02 | 0 | | |
| Crib dragging / two-time pad | crypto/02 | 0 | | |
| Encodages (base64/32/hex) ≠ chiffrement | crypto/02 | 0 | | |
| ★ RSA : fonctionnement (phi, d, pourquoi ça déchiffre) | crypto/01 | 0 | | |
| ★ RSA petit e / Håstad | crypto/01 | 0 | | |
| ★ RSA module commun (Bézout) | crypto/01 | 0 | | |
| RSA Wiener (fractions continues) | crypto/01 | 0 | | |
| RSA Fermat / pgcd / Pollard p-1 | crypto/01 | 0 | | |
| RSA fuite de dp / Coppersmith (idée) | crypto/01 | 0 | | |
| ★ AES ECB : pourquoi c'est faible + byte-at-a-time | crypto/03 | 0 | | |
| ★ AES CBC : bitflip | crypto/03 | 0 | | |
| ★ AES CBC : padding oracle | crypto/03 | 0 | | |
| CTR : réutilisation de nonce | crypto/03 | 0 | | |
| Hash length extension | crypto/04 | 0 | | |
| ECDSA nonce réutilisé | crypto/05 | 0 | | |
| DH / log discret / Pohlig-Hellman | crypto/06 | 0 | | |
| SageMath : GF(p), factor, discrete_log | crypto/06 | 0 | | |

## Reverse engineering

| Notion | Fiche | Niveau | Date | Preuve |
|---|---|---|---|---|
| ★ Lire de l'assembleur x86-64 (mov, cmp, test, jz/jnz, call) | reverse/01 | 0 | | |
| ★ Convention d'appel System V (rdi, rsi, rdx… → rax) | reverse/01 | 0 | | |
| ELF : sections, strippé, PIE, PLT/GOT | reverse/01 | 0 | | |
| ★ Ghidra : trouver le check, renommer, retyper | reverse/02 | 0 | | |
| ★ gdb : breakpoints, registres, mémoire | reverse/02 | 0 | | |
| ltrace / strace : ce qu'ils montrent et pourquoi | reverse/02 | 0 | | |
| Patching (74↔75, NOP, JMP) | reverse/03 | 0 | | |
| UPX : packing / unpacking | reverse/03 | 0 | | |
| Anti-debug ptrace et 3 contournements | reverse/03 | 0 | | |
| ★ Z3 : modéliser des contraintes (BitVec, signé/non signé) | reverse/04 | 0 | | |
| angr : exécution symbolique (find/avoid) | reverse/04 | 0 | | |
| .pyc : version, décompilation, dis | reverse/05 | 0 | | |
| .NET : pourquoi ça se décompile si bien | reverse/05 | 0 | | |
| APK : structure, jadx, smali | reverse/05 | 0 | | |
| Go : pclntab, GoReSym | reverse/05 | 0 | | |
| Frida : hook onEnter/onLeave | reverse/06 | 0 | | |
| Unicorn : émuler une fonction | reverse/06 | 0 | | |
| VM maison : dispatch, désassembleur | reverse/06 | 0 | | |

## Bilan

| Date | Nb de lignes ≥ 2 | Nb de ★ à 3 | Point faible à travailler demain |
|---|---|---|---|
| | | | |
