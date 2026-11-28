# Fiche crypto 05 — ECDSA : réutilisation de nonce

## Idée en une phrase
Chaque signature ECDSA utilise un nombre secret k (le *nonce*). Si k est réutilisé, ou même seulement prévisible,
**la clé privée tombe avec deux équations à deux inconnues**.

## Mécanique
Paramètres : courbe, point générateur G d'ordre n, clé privée d, clé publique Q = d·G, z = hash(message) en entier.
- Signature : r = (k·G).x mod n ; **s = k⁻¹ (z + r·d) mod n**.
- Si deux signatures partagent le même k, elles ont le **même r** (c'est ainsi qu'on repère la faille).

Calcul (à savoir dérouler au tableau) :
```
s₁·k = z₁ + r·d
s₂·k = z₂ + r·d
-------------------- on soustrait
(s₁ − s₂)·k = z₁ − z₂      ⇒  k = (z₁ − z₂)·(s₁ − s₂)⁻¹ mod n
d = (s₁·k − z₁)·r⁻¹ mod n
```

## Reconnaître
Deux signatures avec des **r identiques**, un k généré par `random` (non cryptographique), un k égal à un compteur ou au temps,
ou un k dérivé du message de façon naïve.

## Culture (montre la profondeur)
- **Sony PS3 (2010)** : k constant dans les signatures du firmware, ce qui a permis de retrouver la clé privée de signature de Sony.
- Des portefeuilles Bitcoin vidés à cause de nonces répétés (générateurs aléatoires défaillants sur Android en 2013).
- Même avec quelques **bits** de k qui fuient (nonces biaisés), on récupère d par une attaque de **réseau** (Hidden Number Problem + LLL).

## Contre-mesure
Nonce **déterministe RFC 6979** (k = HMAC(d, z)), ou Ed25519 qui l'intègre par construction.

## Auto-test
1. Comment repère-t-on visuellement la réutilisation de k ?
2. Pourquoi une division devient-elle une multiplication par un inverse modulaire ?
3. Si k₂ = k₁ + 1 (nonces liés), l'attaque reste-t-elle possible ? (oui : réécris le système.)
