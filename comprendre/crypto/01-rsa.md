# Fiche crypto 01 — RSA

## L'idée en une phrase
Multiplier deux grands premiers est facile ; retrouver p et q à partir de n = p·q est difficile.
**Toutes les attaques de CTF contournent ce problème difficile au lieu de le résoudre.**

## La mécanique (à savoir refaire sur papier)
- n = p·q, φ(n) = (p−1)(q−1)
- e public, avec pgcd(e, φ) = 1 ; d = e⁻¹ mod φ (clé privée)
- Chiffrer : c = mᵉ mod n. Déchiffrer : m = cᵈ mod n.
- **Pourquoi ça marche :** e·d = 1 + kφ, donc m^(ed) = m · (m^φ)^k ≡ m · 1 = m (théorème d'Euler).
- **Conséquence clé :** connaître φ(n), ou n'importe quel facteur de n, revient à connaître d.

Mini-exemple à la main : p = 5, q = 11 → n = 55, φ = 40, e = 3, d = 27 (3·27 = 81 = 2·40 + 1).
m = 2 → c = 8 ; 8²⁷ mod 55 = 2. ✔

## Les attaques : intuition et reconnaissance

| Attaque | Ce qu'on voit dans le challenge | Intuition (ce que tu dis au jury) |
|---|---|---|
| **Petit e** | e = 3, pas de padding, message court | « mᵉ < n, donc le "mod n" n'a jamais agi : c est une simple puissance entière, on prend la racine cubique. » |
| **Håstad** | même e = 3, **3 modules différents**, même message | « Le CRT recolle les trois congruences en une seule modulo n₁n₂n₃. Comme m < chaque nᵢ, m³ < n₁n₂n₃ : on retombe sur le cas précédent. » |
| **Module commun** | **même n**, deux e premiers entre eux, même m | « Bézout donne u·e₁ + v·e₂ = 1. Donc c₁ᵘ·c₂ᵛ = m^(ue₁+ve₂) = m. Pas besoin de factoriser. » |
| **Premier partagé** | plusieurs n | « pgcd(n₁, n₂) se calcule instantanément. S'il vaut p ≠ 1, les deux clés sont cassées. » |
| **Fermat** | p et q « proches » (générés l'un après l'autre) | « n = a² − b² avec a ≈ √n. Si p − q est petit, on trouve a en quelques itérations. » |
| **Wiener** | e **énorme** (presque aussi grand que n) | « e·d − kφ = 1 et φ ≈ n, donc k/d ≈ e/n. Si d < n^¼/3, k/d est une réduite de la fraction continue de e/n. » |
| **Pollard p−1** | rien d'évident ; p−1 a été choisi friable | « Si p−1 divise B!, alors a^(B!) ≡ 1 mod p, donc pgcd(a^(B!) − 1, n) = p. » |
| **n premier** | n est premier (erreur du dev) | « φ(n) = n − 1 directement. » |
| **Fuite de dp** | dp = d mod (p−1) donné | « e·dp ≡ 1 mod (p−1), donc 2^(e·dp) ≡ 2 mod p, donc p = pgcd(2^(e·dp) − 2, n). » |
| **Coppersmith** | une partie de m ou de p est connue | « On cherche une petite racine d'un polynôme modulo n : LLL la trouve si l'inconnue est assez petite (< n^(1/e) pour m). » |
| **Malléabilité** | oracle qui déchiffre tout sauf c | « (2ᵉ·c)ᵈ = 2·m : on fait déchiffrer 2ᵉ·c puis on divise par 2. » |

## Erreurs classiques
- Oublier que `pow(x, -1, n)` exige pgcd(x, n) = 1.
- Module commun : u ou v est **négatif**, il faut inverser cᵢ modulo n (le toolkit le gère, mais sache-le).
- Håstad avec seulement 2 chiffrés pour e = 3 : il en faut **e**.
- Convertir m en texte : `long_to_bytes(m)` et non `str(m)`.
- Croire qu'e = 65537 « protège ». C'est le **padding** (OAEP) qui protège contre petit e, Håstad et la malléabilité.

## Contre-mesures (à écrire dans le write-up)
RSA-**OAEP** pour chiffrer, RSA-**PSS** pour signer, des premiers aléatoires **indépendants** de 1024 bits ou plus,
jamais de module partagé, d de taille normale (pas de « d petit » pour gagner en vitesse).

## Auto-test (réponds sans regarder)
1. Pourquoi m^(ed) ≡ m mod n ?
2. Dans le module commun, pourquoi faut-il pgcd(e₁, e₂) = 1 ?
3. Pourquoi Håstad nécessite-t-il que m soit le **même** pour les trois destinataires ?
4. Quel indice dans les paramètres te fait penser à Wiener ? Et à Fermat ?
5. Que faire si aucune attaque automatique ne marche ? (3 pistes)
