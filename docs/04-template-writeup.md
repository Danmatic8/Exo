# [Catégorie] Nom du challenge — XXX points

**Équipe :** ...  **Résolu par :** ...  **Heure :** J1 14h32  **Flag :** `CONGO{...}`

## 1. Énoncé et fichiers fournis
- Énoncé (copie exacte) :
- Fichiers : `chall` (ELF64, stripped, PIE) — sha256 : ...

## 2. Reconnaissance
Ce que j'ai observé en premier et **ce que j'en ai déduit** :
- `file` / `triage` : ...
- indice dans le titre / l'énoncé : ...

## 3. Identification de la vulnérabilité
Explique **avec tes mots** quelle est la faiblesse et **pourquoi** elle est exploitable.
Mets les équations si c'est de la crypto (ex. : `s1 - s2 = k⁻¹(z1 - z2) mod n`)
et le pseudo-code clé si c'est du reverse (extrait de Ghidra, commenté).

## 4. Exploitation pas à pas
1. ...
2. ...
Script final (commenté) :
```python
# solve.py
```

## 5. Impasses rencontrées
Ce qui n'a pas marché et pourquoi. C'est la meilleure preuve de compréhension humaine.

## 6. Contre-mesure
Comment le développeur aurait dû faire (ex. : OAEP au lieu de RSA brut, HMAC au lieu de `sha1(secret‖msg)`, nonce RFC 6979).
