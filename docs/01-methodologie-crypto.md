# 01 — Méthodologie Crypto : arbre de décision

## A. Identifier ce qu'on a devant soi

| Indice | Piste | Outil |
|---|---|---|
| Lettres seules, ponctuation conservée | César / ROT / Vigenère / Affine / substitution | `classical.py`, dCode.fr, quipqiup (substitution) |
| `=` à la fin, `A-Za-z0-9+/` | base64 (souvent empilé) | `decode.py` |
| Que des `0-9a-f` | hex | `decode.py` |
| Gros entiers `n`, `e`, `c` | RSA | `rsa_attack.py -f` |
| `p`, `g`, `A`, `B` | Diffie-Hellman / logarithme discret | `dlog.py` |
| `r`, `s`, courbe | ECDSA / DSA | `ecdsa_nonce.py` |
| Binaire à haute entropie, sans en-tête | XOR / stream cipher | `xor_attack.py` |
| Code serveur avec `AES` | lire le **mode** et ce qu'on contrôle | `aes_attacks.py` |
| `sha1(secret + msg)` | length extension | `hash_ext.py` |
| `random.seed(time)` / `getrandbits` | PRNG prédictible | reproduire la graine / randcrack (624 sorties) |

**Réflexe d'expert** : dans un challenge crypto avec du code source, la faiblesse est **toujours** une ligne précise. Lis le code en te demandant :
« qu'est-ce qui est **réutilisé** (nonce, clé, IV, k, p) ? », « qu'est-ce qui est **petit** (e, d, p-1, clé, graine) ? »,
« qu'est-ce que **je contrôle** (input, IV, ciphertext) ? », « quel **oracle** ai-je (erreur, temps, longueur) ? ».

## B. RSA — checklist complète (`rsa_attack.py` couvre 1 à 10)

1. `n` premier, ou `n = p²` → phi direct
2. `e` petit (3, 5) sans padding → racine e-ième (`m^e < n`)
3. même `m`, même petit `e`, `e` modules différents → **Håstad** (CRT puis racine)
4. même `n`, deux `e` premiers entre eux, même `m` → **module commun** (Bézout)
5. plusieurs `n` → **pgcd** deux à deux (premier partagé)
6. `p`, `q` proches → **Fermat**
7. `e` énorme (presque n) → `d` petit → **Wiener** (ou Boneh-Durfee dans Sage si d < n^0.292)
8. `p-1` friable → **Pollard p-1**
9. `n` < 256 bits → factorisation directe (sympy, yafu, cado-nfs) ; sinon **factordb.com** (si Internet)
10. facteur fourni / fuite → `rsa_attack.py -p`
11. **Fuites partielles** (non auto, à faire dans Sage) :
    - `dp = d mod (p-1)` connu → `p = gcd(pow(2, e*dp, n) - 2, n)` (marche presque toujours)
    - bits de poids fort de `p` connus → **Coppersmith** (`small_roots` dans Sage)
    - `m` = préfixe connu + petite inconnue → Coppersmith stéréotypé
12. **Oracle de déchiffrement** qui refuse `c` → envoyer `c * 2^e mod n`, puis diviser par 2 (malléabilité)
13. **LSB oracle** (parité du clair) → recherche dichotomique sur `m` en log2(n) requêtes
14. `gcd(e, phi) ≠ 1` → racines e-ièmes modulaires (`nth_root` dans Sage, ou AMM)

## C. AES / chiffrement symétrique

| Situation | Attaque | Principe en une phrase |
|---|---|---|
| ECB + oracle `E(input‖secret)` | byte-at-a-time | aligner l'octet inconnu en fin de bloc, comparer 256 candidats |
| ECB + cookie structuré | cut-and-paste | les blocs sont indépendants → on les réordonne (`role=admin` aligné dans son propre bloc) |
| CBC + erreur de padding observable | padding oracle | `P = D(C) ⊕ C_prev` ; on devine `D(C)` octet par octet grâce à l'oracle |
| CBC + clair contrôlé, cookie modifiable | bit-flipping | flipper le bloc i-1 modifie le clair du bloc i de façon déterministe |
| CBC avec IV = clé | récupérer la clé | envoyer `C1‖0‖C1` → `K = P'1 ⊕ P'3` |
| CTR/OFB/stream avec nonce réutilisé | two-time pad | `C1 ⊕ C2 = P1 ⊕ P2` → crib dragging (`xor_attack.py --crib`) |
| Clé dérivée d'un petit espace (date, 4 chiffres, mot) | bruteforce | boucle Python sur l'espace de clés |
| GCM avec nonce réutilisé | forbidden attack | retrouver H (polynômes GF(2^128), Sage) → forger des tags |

Client réseau minimal (pwntools) pour brancher un oracle sur `aes_attacks.py` :

```python
from pwn import remote, context
context.log_level = "error"
r = remote("10.10.0.5", 9001)            # IP du VPN de la finale
r.recvuntil(b"> ")
def oracle(data: bytes) -> bytes:
    r.sendline(data.hex().encode())
    out = bytes.fromhex(r.recvline().strip().decode())
    r.recvuntil(b"> ")
    return out
```

## D. Hash, signatures, courbes elliptiques

- `H(secret‖msg)` avec MD5/SHA1/SHA2 → **length extension** (`hash_ext.py`), la longueur du secret est souvent à bruteforcer.
- ECDSA : même `r` dans deux signatures = même nonce → `ecdsa_nonce.py`. Nonces biaisés ou à bits connus → réseau (LLL, Sage).
- Courbe à **ordre friable**, courbe **anomale** (ordre = p, attaque de Smart), courbe **singulière** → dans Sage, `E.order().factor()` d'abord.
- Point invalide (le serveur ne vérifie pas qu'il est sur la courbe) → invalid curve attack + CRT.

## E. Diffie-Hellman / logarithme discret

1. `factor(p-1)` : si tous les facteurs sont petits → Pohlig-Hellman (`dlog.py`, instantané).
2. Secret `a` petit (< 2^40) → BSGS ou Pollard kangaroo borné.
3. `g` d'ordre petit → le log vit dans un petit sous-groupe.
4. Sage : `discrete_log(Mod(A, p), Mod(g, p))` fait tout ça automatiquement.

## F. Classique

- **César/ROT** : 26 essais. **ROT47** si la ponctuation change aussi.
- **Vigenère** : IC et Kasiski pour la longueur, puis chi² par colonne (`classical.py vigenere`). Avec un texte court, utilise le crib `CONGO{` : `clé[i] = chiffré[i] - clair[i]`.
- **Substitution monoalphabétique** : quipqiup.com ou fréquences et mots courants à la main.
- **XOR** : un seul octet = 256 essais ; clé répétée = Hamming puis colonnes ; le crib `CONGO{` donne 6 octets de clé directement.

## G. SageMath — les 10 lignes à connaître par cœur

```python
F = GF(p); g = F(2); A = F(A); discrete_log(A, g)                 # DLP
factor(n); is_prime(n); next_prime(x); crt([r1,r2],[m1,m2])       # arithmétique
E = EllipticCurve(GF(p), [a, b]); E.order(); P = E(x, y); P.order()
P.discrete_log(Q)                                                 # ECDLP (si ordre friable)
R.<x> = PolynomialRing(Zmod(n)); f = (hi + x)^e - c; f.small_roots(X=2^k, beta=1)   # Coppersmith
M = Matrix(ZZ, [[...]]); M.LLL()                                  # réseaux
```
