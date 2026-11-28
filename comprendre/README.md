# comprendre/ — comprendre en profondeur et convaincre le jury

Le toolkit te fait **gagner du temps**. Ce dossier te fait **gagner tes points** : le règlement annule tout flag
« justifié par un texte généré sans compréhension humaine ». Le jury lit tes write-ups et peut te poser des questions.
L'objectif est donc d'être capable d'expliquer **chaque attaque, sans notes, en 2 minutes**.

## Contenu

| Fichier | Rôle |
|---|---|
| `00-convaincre-le-jury.md` | Ce que le jury cherche, comment structurer, les phrases qui montrent la maîtrise, les erreurs qui trahissent un copier-coller |
| `grille-auto-evaluation.md` | **Ton tableau de bord** : niveau 0 à 3 par notion, avec la preuve. À mettre à jour chaque jour. |
| `crypto/*.md` | Une fiche par famille d'attaque : intuition, maths minimales, comment la reconnaître, erreurs, « ce qu'on dit au jury », auto-test |
| `reverse/*.md` | Même chose pour le reverse : x86, Ghidra, anti-debug, Z3/angr, formats, analyse dynamique |
| `quiz.md` | 40 questions de type oral, réponses cachées : à faire à J7 et J13 |
| `journal/` | Ton journal d'apprentissage quotidien (modèle fourni) : c'est la matière première de tes write-ups |

## Méthode de travail (technique de Feynman, adaptée au CTF)

1. **Résous** un challenge du lab (ou de CryptoHack ou root-me).
2. **Ferme tout** et explique l'attaque à voix haute, ou par écrit dans `journal/`, comme à quelqu'un qui débute.
3. Là où tu bloques ou deviens flou, c'est un **trou de compréhension** : relis la fiche et refais le calcul sur papier.
4. **Simplifie** : si tu ne peux pas l'expliquer en 3 phrases, tu ne l'as pas encore compris.
5. Mets à jour `grille-auto-evaluation.md` (niveau et preuve).

## Les 4 niveaux

| Niveau | Signification | Preuve attendue |
|---|---|---|
| 0 | Je ne connais pas | — |
| 1 | Je sais **reconnaître** la situation et lancer l'outil | le triage ou l'outil a trouvé le flag |
| 2 | Je sais **l'expliquer** sans notes (Feynman) | entrée dans le journal écrite de mémoire |
| 3 | Je sais **le refaire à la main** et l'adapter à une variante | script écrit from scratch, ou variante résolue |

**Objectif avant la finale : niveau 2 partout, niveau 3 sur RSA, AES et la lecture Ghidra.**
