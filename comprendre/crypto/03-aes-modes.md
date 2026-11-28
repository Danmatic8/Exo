# Fiche crypto 03 — AES et modes opératoires

## Le message principal à faire passer au jury
**AES lui-même n'est jamais cassé en CTF.** Ce qui est attaqué, c'est le **mode** (ECB, CBC, CTR) ou un **oracle**
que le serveur laisse fuiter. Dis-le explicitement : c'est la marque d'une vraie compréhension.

AES chiffre des blocs de **16 octets**. Un mode décrit comment enchaîner les blocs.

## ECB (Electronic Code Book)
- Cᵢ = E(Pᵢ) : chaque bloc est chiffré **indépendamment**, donc deux blocs clairs identiques donnent deux blocs chiffrés identiques.
- Image classique : le « pingouin ECB » (la silhouette reste visible).
- **Byte-at-a-time** (oracle E(entrée ‖ secret)) :
  1. On envoie 15 × « A » : le 16e octet du premier bloc est le 1er octet du secret. On note ce bloc chiffré.
  2. On essaie « AAAAAAAAAAAAAAA » + x pour les 256 valeurs de x. Le bloc identique révèle x.
  3. On décale d'un octet et on recommence. Coût : au plus 256 requêtes par octet.
- **Cut-and-paste** : comme les blocs sont indépendants, on peut **réordonner** des blocs chiffrés pour construire `role=admin`.

## CBC (Cipher Block Chaining)
- Chiffrement : Cᵢ = E(Pᵢ ⊕ Cᵢ₋₁), avec C₀ = IV.
- Déchiffrement : **Pᵢ = D(Cᵢ) ⊕ Cᵢ₋₁** ← c'est LA formule à retenir, elle explique les deux attaques.

### Bit-flipping
Modifier un octet de Cᵢ₋₁ modifie **le même octet** de Pᵢ, de façon contrôlée : Pᵢ' = Pᵢ ⊕ Δ.
Pour transformer « user » en « admi », on XOR Cᵢ₋₁ avec (« user » ⊕ « admi »). Le bloc Pᵢ₋₁ devient du charabia.
**Phrase jury :** « CBC garantit la confidentialité, pas l'intégrité. Sans MAC, le chiffré est malléable. »

### Padding oracle
- PKCS#7 : il manque n octets pour finir le bloc, on ajoute n octets valant n (`…03 03 03`). Si le bloc est déjà plein, on ajoute un bloc complet de `0x10`.
- Le serveur répond différemment selon que le padding est valide ou non : c'est un **oracle**.
- Attaque sur un bloc C : on forge un « faux bloc précédent » X et on envoie X ‖ C.
  - On essaie les 256 valeurs du dernier octet de X. Quand le padding est valide, le clair se termine par `01`, donc D(C)[15] = X[15] ⊕ 0x01.
  - On fixe ce dernier octet pour produire `02`, puis on attaque l'avant-dernier octet, et ainsi de suite.
  - Une fois D(C) connu, P = D(C) ⊕ (vrai Cᵢ₋₁).
- Coût : au plus 256 × 16 requêtes par bloc. **La clé n'est jamais récupérée, et ce n'est pas nécessaire.**
- Subtilité (montre ton niveau) : au premier octet, un faux positif est possible si le clair se termine déjà par `02 02`. On le lève en modifiant l'avant-dernier octet et en revérifiant.

## CTR / OFB / flux
- C = P ⊕ keystream(clé, nonce). Si le nonce est **réutilisé**, c'est un two-time pad : C₁ ⊕ C₂ = P₁ ⊕ P₂.

## Contre-mesures
Chiffrement **authentifié** (AES-GCM avec un nonce unique, ou encrypt-then-MAC), **jamais d'ECB**, messages d'erreur uniformes,
comparaisons en temps constant.

## Auto-test
1. Écris de mémoire la formule de déchiffrement CBC. Que se passe-t-il si on modifie l'IV ?
2. Pourquoi l'attaque padding oracle n'a-t-elle pas besoin de la clé ?
3. Combien de requêtes, au maximum, pour déchiffrer 3 blocs ?
4. Pourquoi ECB fuit-il de l'information même sans oracle ?
