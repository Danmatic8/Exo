# Fiche reverse 04 — Z3 et angr (résolution automatique)

## Z3 : un solveur SMT
- **Idée :** on décrit les contraintes (« le caractère 0 fois 3, plus le caractère 1, vaut 0x1A4 ») et Z3 trouve des valeurs qui les satisfont toutes, ou prouve qu'il n'y en a pas (`unsat`).
- **Pourquoi c'est légitime face au jury :** on ne « devine » pas. On **traduit fidèlement** la logique du binaire en équations, et le solveur fait l'algèbre.
  C'est la traduction qui demande de la compétence ; il faut donc montrer dans le write-up le pseudo-code et sa traduction ligne à ligne.
- **Le piège n°1 : les types.**
  - `BitVec(…, 8)` modélise un octet avec débordement modulo 256, **comme le C**. Un `Int` Z3 est un entier mathématique sans débordement, donc un modèle faux.
  - Signé ou non signé : `char` est signé sur x86. On utilise `SignExt`/`ZeroExt` comme les `movsx`/`movzx` du binaire.
  - Pour les comparaisons non signées, utiliser `ULT`/`UGT`. `<` et `>` sont **signés** sur les BitVec.
- Si `unsat` : une contrainte est mal recopiée. Ajoute-les une par une pour trouver la fautive.

## angr : exécution symbolique
- **Idée :** angr exécute le binaire avec une entrée **symbolique** (des variables, pas des valeurs). À chaque `if`, il garde les deux chemins avec leurs conditions.
  Quand il atteint « Correct », il demande au solveur une entrée qui satisfait les conditions du chemin.
- `find` = adresse ou sortie du succès, `avoid` = échec (pour élaguer).
- **Limite : l'explosion des chemins** (boucles dépendant de l'entrée, hash, crypto). Dans ce cas, on revient à Z3 en modélisant à la main, ou on ajoute des *hooks*.

## Comment choisir
| Situation | Outil |
|---|---|
| Équations explicites et lisibles | Z3 (rapide, contrôlé, facile à expliquer) |
| Logique tordue, beaucoup de branches, peu de boucles | angr |
| Transformation inversible (xor, add, permutation) | **ni l'un ni l'autre** : on écrit l'inverse en Python (plus simple à expliquer) |
| Hash cryptographique de l'entrée | aucun : c'est un bruteforce (si l'espace est petit) ou un patch |

## Auto-test
1. Pourquoi `Int` au lieu de `BitVec` donne-t-il une solution fausse ?
2. Qu'est-ce que l'explosion des chemins ?
3. Comment justifier au jury l'usage d'un solveur ?
