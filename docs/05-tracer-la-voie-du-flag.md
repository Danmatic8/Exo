# 05 — Tracer la voie qui mène au flag

Un flag trouvé par un script ne vaut rien en finale si tu ne sais pas **expliquer comment il est sorti**.
Le write-up est obligatoire pour le top 10, et un write-up « IA / copié sans compréhension » fait annuler le flag.
Ce document décrit ce qui se passe quand un de nos scripts trouve un flag, et ce que **toi** tu dois faire ensuite.

---

## 1. Ce que les scripts font automatiquement

Dès qu'un outil sort un `CONGO{...}`, il ajoute une entrée dans **`ETAPES.md`**, à côté du fichier analysé :

```
lab/challenges/c14_layers/mystery.txt   ->   lab/challenges/c14_layers/ETAPES.md
```

Le terminal l'annonce :

```
[i] étapes documentées -> .../c14_layers/ETAPES.md
```

| Outil | Ce qu'il documente |
|---|---|
| `toolkit/crypto/decode.py` | chaque couche (base64, hex, zlib, rot13…) : **comment la reconnaître**, la commande Linux équivalente, l'aperçu après décodage, et **la chaîne complète en une commande** (`cat f \| base64 -d \| …`) |
| `toolkit/crypto/rsa_attack.py` | paramètres (taille de n, e), attaques essayées sans succès, **l'attaque qui marche + pourquoi**, la vérification `m^e mod n == c`, la conversion entier → texte |
| `toolkit/crypto/classical.py` | César (26 décalages, chi²), Affine (312 clés), Atbash/ROT13, Vigenère (Kasiski → IC → clé colonne par colonne) |
| `toolkit/crypto/xor_attack.py` | XOR un octet (256 essais), clé répétée (Hamming → colonnes), crib (`k = c ⊕ m`) |
| `toolkit/triage.py` | rien directement, mais il lance `rsa_attack` et `decode`, qui écrivent leur journal |

Le journal est écrit **seulement si un flag est trouvé**. Chaque nouvelle exécution **s'ajoute** à la fin du fichier, rien n'est écrasé.

Réglages (variables d'environnement) :

```bash
CTF_ETAPES_DIR=finale/notes python toolkit/crypto/decode.py -f x.txt   # écrire ailleurs
CTF_NO_ETAPES=1 python toolkit/crypto/decode.py -f x.txt               # ne rien écrire
```

## 2. À quoi ressemble une entrée

```markdown
## 2026-11-25 14:03 · decode.py · mystery.txt

**Commande lancée :** `python toolkit/crypto/decode.py -f .../mystery.txt`
**Flag :** `CONGO{...}`

### Étapes suivies par l'outil
1. **Lecture du fichier**
2. **Décodage base64**
   - pourquoi : alphabet A-Z a-z 0-9 + /, longueur multiple de 4, souvent terminé par = …
   - à la main : `base64 -d`
   - résultat : `x.....`
3. **Décodage zlib/gzip**
   - pourquoi : en-tête 78 9c / 78 da (zlib) ou 1f 8b (gzip) : c'est compressé
   …
6. **Tout en une commande**
   - à la main : `cat mystery.txt | base64 -d | python3 -c "…zlib…" | base32 -d | xxd -r -p | tr 'A-Za-z' 'N-ZA-Mn-za-m'`

### Pour ton write-up (avec TES mots, pas en copiant ce fichier)
- [ ] Combien de couches et dans quel ordre ? Pourquoi cet ordre se défait à l'envers ?
- [ ] Encodage ≠ chiffrement : pourquoi aucune de ces couches ne protège le secret ?
- [ ] Qu'est-ce qui, dans le fichier ou l'énoncé, t'a mis sur cette piste ?
- [ ] Refais chaque commande « à la main » ci-dessus : obtiens-tu le même flag ?
…
```

Trois lignes par étape, toujours les mêmes :

- **pourquoi** : l'indice qui permet de reconnaître la situation, ou la propriété mathématique exploitée. C'est ce que le jury veut entendre.
- **à la main** : la commande ou le calcul pour refaire l'étape **sans notre outil**. C'est ta preuve que tu as compris.
- **résultat** : un aperçu de la sortie, pour vérifier que tu obtiens la même chose.

## 3. La procédure quand un flag tombe

```
FLAG TROUVÉ ─► 1. ne pas soumettre tout de suite (sauf course au first blood, voir plus bas)
              2. ouvrir ETAPES.md
              3. rejouer les commandes « à la main »
              4. répondre aux questions de la checklist
              5. soumettre
              6. journal + grille
              7. write-up (finale : < 72 h)
```

### Étape 1 — Vérifier le flag
- Format exact `CONGO{...}` ? Pas d'espace, pas de caractère en trop ?
- Plusieurs flags affichés ? Le journal retient le chemin **le plus court** (decode) ou la première attaque qui réussit (RSA). Si tu doutes, compare avec l'énoncé.
- 10 essais par flag : un essai raté coûte cher, une vérification coûte 10 secondes.

### Étape 2 — Lire `ETAPES.md`
```bash
cat lab/challenges/c14_layers/ETAPES.md        # ou ouvre-le dans VS Code (aperçu Markdown : Ctrl+Shift+V)
```
Lis chaque **pourquoi**. Si tu ne comprends pas une ligne, va voir la fiche correspondante dans `comprendre/crypto/` avant d'aller plus loin.

### Étape 3 — Rejouer à la main
Copie les commandes « à la main » une par une dans le terminal et compare avec les « résultat ».
- Pour `decode.py` : fais d'abord couche par couche, **puis** la commande « Tout en une commande ».
- Pour `rsa_attack.py` : ouvre `python`, colle `n`, `e`, `c` depuis le fichier, puis tape les lignes « à la main ».
- Pour `classical.py` / `xor_attack.py` : vérifie la clé sur **une lettre** ou **un octet** à la main (`C` + 13 = `P`, `0x43 ^ 0x2a = ?`).

Si une commande « à la main » ne marche pas, tu viens de trouver un point à comprendre. C'est le moment d'apprendre, pas de passer au challenge suivant.

### Étape 4 — Répondre à la checklist
Les questions en bas de l'entrée sont celles que le jury peut poser à l'oral. Réponds **par écrit**, en 1-2 phrases, dans ton journal (`comprendre/journal/AAAA-MM-JJ.md`). Si tu ne sais pas répondre à une question, ton niveau sur cette notion est 1, pas 2 (voir la grille).

### Étape 5 — Soumettre
```bash
python lab/submit.py c14 "CONGO{...}"          # lab
```
En finale : sur la plateforme.

> **First blood (+20 %)** : en finale, si le challenge vaut beaucoup et que tu es sûr du format, soumets **d'abord** (étape 5), puis fais 2-4 tout de suite après. `ETAPES.md` garde la trace, rien n'est perdu.

### Étape 6 — Journal + grille
- `comprendre/journal/` : copie les **pourquoi** reformulés avec tes mots, et tes réponses à la checklist.
- `comprendre/grille-auto-evaluation.md` : mets à jour le niveau de la notion, avec la preuve (« c14 refait à la main sans outil »).

### Étape 7 — Write-up (finale)
Pars de `docs/04-template-writeup.md`. `ETAPES.md` te donne le **squelette** (ordre des étapes, commandes, valeurs) ; le texte, les explications et les schémas viennent de toi.

| Section du template | D'où vient le contenu |
|---|---|
| Reconnaissance | ce que **tu** as vu en lisant le fichier/l'énoncé (pas dans ETAPES.md : c'est ton raisonnement) |
| Analyse / faiblesse | les lignes **pourquoi**, reformulées |
| Exploitation | les commandes **à la main** (pas « j'ai lancé decode.py ») |
| Flag | la ligne **Flag** |
| Leçon / correctif | ta réponse à « comment le concepteur aurait-il dû faire ? » |

## 4. Ce que les scripts ne documentent PAS (à noter toi-même)

| Situation | Que noter à la main |
|---|---|
| `aes_attacks.py` (ECB, padding oracle, bitflip) | la fonction oracle que tu as écrite, le nombre de requêtes, ce que répond le serveur |
| `hash_ext.py` | la longueur du secret testée, le message forgé, la réponse du serveur |
| `ecdsa_nonce.py`, `dlog.py` | les valeurs (r, s, h ou p, g, A), la factorisation de p-1, le calcul de k / d / x |
| Reverse (Ghidra, gdb, z3, patch) | adresse de la fonction de vérification, condition trouvée, contraintes Z3, octets patchés (avant → après) |
| Flag trouvé à la main | tout : c'est le cas idéal pour le jury |

Modèle à copier dans `ETAPES.md` (ou le journal) pour ces cas :

```markdown
## <date> · <outil ou "à la main"> · <fichier>
**Flag :** `CONGO{...}`
1. **<ce que j'ai fait>**
   - pourquoi : <l'indice / la faiblesse>
   - à la main : `<commande ou calcul>`
   - résultat : `<ce que j'ai obtenu>`
```

## 5. Pièges

- **`ETAPES.md` contient le flag.** En finale, ne le partage pas et ne le mets pas sur GitHub (le dossier `finale/` est déjà ignoré par git, comme `lab/challenges/`).
- **Lancer un outil sur un challenge du lab = écrire la solution à côté.** Si tu veux d'abord chercher seul, lance l'outil seulement après, ou avec `CTF_NO_ETAPES=1`.
- **Copier `ETAPES.md` dans le write-up = flag annulé.** C'est une trace machine, au style reconnaissable. Le jury attend ton raisonnement.
- **Le journal décrit le chemin de l'outil, pas forcément le plus élégant.** Exemple : RSA liste les attaques testées dans l'ordre du script. Dans le write-up, explique plutôt **pourquoi tu savais** que c'était cette attaque (e = 3, e énorme, p et q proches…).
