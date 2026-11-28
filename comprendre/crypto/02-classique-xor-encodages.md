# Fiche crypto 02 — Chiffrements classiques, XOR, encodages

## Encodage ≠ chiffrement (à dire clairement au jury)
base64, hex et base32 **n'ont pas de clé** : c'est une représentation, réversible par tout le monde.
Dire « le flag était chiffré en base64 » est une **faute de vocabulaire** que le jury remarquera. Dis « encodé ».

## César / ROT13
- Décalage fixe de k lettres : 26 clés possibles, donc une recherche exhaustive suffit.
- ROT13 est son propre inverse (13 + 13 = 26).
- **Pour le jury :** « L'espace de clés est de 26 : la sécurité est nulle, l'analyse exhaustive est immédiate. »

## Vigenère
- Plusieurs César, un par lettre de la clé, appliqués de façon cyclique.
- **Étape 1 : la longueur L.**
  - *Kasiski* : un même mot chiffré au même endroit de la clé produit la même séquence, donc les distances entre répétitions sont des multiples de L.
  - *Indice de coïncidence* (IC) : probabilité que deux lettres prises au hasard soient identiques. Langue naturelle ≈ 0,066 (anglais), ≈ 0,078 (français) ; texte aléatoire ≈ 0,038. Avec la bonne L, chaque colonne est un simple César, donc garde l'IC d'une langue naturelle.
- **Étape 2 :** chaque colonne est un César, que l'on casse par analyse de fréquence (test du χ²).
- **Raccourci CTF :** le texte clair contient `CONGO{`, donc clé[i] = (chiffré[i] − clair[i]) mod 26 donne directement 5 lettres de clé.

## XOR
Propriétés à connaître par cœur : a ⊕ a = 0, a ⊕ 0 = a, ⊕ est commutatif et associatif.
Donc **c ⊕ m = k** : connaître le clair revient à connaître la clé.

| Cas | Attaque | Intuition |
|---|---|---|
| Clé de 1 octet | 256 essais, score « ressemble à du texte » | espace de clés minuscule |
| Clé répétée de longueur L | 1) L par distance de Hamming normalisée ; 2) chaque colonne = XOR 1 octet | la bonne L aligne du « texte ⊕ texte », qui diffère de peu de bits |
| Clair connu (crib) | k = c ⊕ « CONGO{ » | XOR est sa propre inverse |
| Même keystream pour 2 messages (two-time pad) | c₁ ⊕ c₂ = m₁ ⊕ m₂, puis crib dragging | la clé s'annule |

**Pourquoi la distance de Hamming marche :** deux octets de texte ASCII diffèrent en moyenne de ~2 à 3 bits, deux octets aléatoires de 4.
Si L est la bonne, bloc₁ ⊕ bloc₂ = texte₁ ⊕ texte₂ (la clé s'annule), donc la distance est faible.

## Erreurs classiques
- Analyse de fréquence sur un texte trop court (< 100 caractères) : utilise plutôt le crib.
- Oublier que Vigenère ne touche pas les chiffres ni `{ } _` : le format du flag reste visible.
- Prendre un multiple de la vraie longueur de clé (L = 12 au lieu de 6) : ça « marche », mais c'est faux à expliquer.

## Auto-test
1. Pourquoi l'IC d'une colonne de Vigenère est-il élevé quand L est correct ?
2. Pourquoi un one-time pad réutilisé n'est-il plus sûr ?
3. Comment trouver 6 octets d'une clé XOR sans aucune analyse statistique ?
