# Fiche crypto 06 — Diffie-Hellman et logarithme discret

## Idée en une phrase
DH repose sur le fait que retrouver a à partir de gᵃ mod p est difficile **si le groupe est bien choisi**.
En CTF, il est presque toujours mal choisi : p − 1 n'a que des petits facteurs.

## Mécanique DH
Alice envoie A = gᵃ mod p, Bob envoie B = gᵇ mod p. Le secret partagé vaut s = Bᵃ = Aᵇ = g^(ab) mod p.
Un attaquant qui retrouve a, à partir de A, calcule s = Bᵃ.

## Pohlig-Hellman (l'attaque n°1 en CTF)
- L'ordre du groupe vaut p − 1. Si p − 1 = q₁^e₁ · q₂^e₂ · … avec tous les qᵢ petits (p − 1 est « friable ») :
  1. Pour chaque qᵢ^eᵢ, on élève à la puissance (p−1)/qᵢ^eᵢ. On tombe dans un **petit sous-groupe**, où le log est facile (BSGS).
  2. On obtient a mod qᵢ^eᵢ pour chaque i.
  3. Le **théorème des restes chinois** recolle le tout en a mod (p − 1).
- Coût ≈ Σ √qᵢ, au lieu de √p.
- **Phrase jury :** « La taille de p (256 bits) n'est pas le problème : c'est la **structure** de p − 1. Le problème se découpe en petits logarithmes indépendants, recollés par le CRT. »

## Baby-step Giant-step (BSGS)
On écrit a = i·m + j avec m ≈ √N. On stocke g^j dans une table (pas de bébé), puis on calcule A·g^(−im) (pas de géant)
jusqu'à trouver une valeur de la table. Coût O(√N) en temps et en mémoire.

## Reconnaître
- On te donne p, g, A, B et un message chiffré avec une clé dérivée de s.
- Premier réflexe : **factoriser p − 1** (Sage `factor(p-1)` ou `dlog.py`).
- Autres cas : secret a petit (BSGS borné), g d'ordre petit, p de petite taille.

## Contre-mesure
Utiliser un **safe prime** p = 2q + 1 (q premier) et g engendrant le sous-groupe d'ordre q, ou des groupes standardisés
(RFC 3526, RFC 7919), ou X25519.

## Auto-test
1. Pourquoi Pohlig-Hellman ne marche-t-il pas avec un safe prime ?
2. Quel est le rôle exact du CRT dans l'attaque ?
3. Coût de BSGS pour un secret de 40 bits ?
