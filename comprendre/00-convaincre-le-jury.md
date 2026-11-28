# Convaincre le jury

## 1. Ce que le jury vérifie vraiment

Un jury de CTF (ici l'ANSSI Congo et GTC) lit des dizaines de write-ups. Il cherche à répondre à **trois questions** :

1. **L'équipe a-t-elle vraiment résolu le challenge elle-même ?** On le voit au chemin réel, aux impasses, aux observations concrètes.
2. **L'équipe comprend-elle pourquoi ça marche ?** On le voit à la faiblesse nommée précisément, à la cause racine et à l'équation ou au code clé.
3. **L'équipe pourrait-elle défendre un système réel ?** On le voit à la contre-mesure proposée.

Un détecteur de « texte IA » humain repère vite : les généralités (« RSA est un algorithme asymétrique très utilisé… »),
l'absence de valeurs concrètes, un chemin trop parfait, et un vocabulaire juste mais **sans lien avec les données du challenge**.

## 2. Les 7 marqueurs d'un write-up qui impressionne

| Marqueur | Exemple faible | Exemple fort |
|---|---|---|
| **Observation concrète** | « On voit que e est petit » | « e = 3 et c fait 640 bits alors que n en fait 2048 : c < n^(1/3)… donc m³ < n, le modulo n'a jamais été appliqué. » |
| **Cause racine nommée** | « Le chiffrement est faible » | « Le nonce k est réutilisé : les deux signatures ont le même r = (kG).x » |
| **Raisonnement, pas recette** | « On utilise l'attaque X » | « Puisque s₁ − s₂ = k⁻¹(z₁ − z₂), on isole k, puis d. » |
| **Impasse honnête** | (rien) | « Nous avons d'abord testé Fermat (p, q proches) : sans résultat après 10⁶ itérations, d'où le passage à Wiener car e ≈ n. » |
| **Vérification** | « Le flag est … » | « Vérification : pow(m, e, n) == c, et le binaire affiche "Correct!" avec ce flag. » |
| **Code minimal commenté** | 200 lignes collées | 15 lignes : **la** partie qui exploite la faiblesse, commentée |
| **Contre-mesure précise** | « Il faut sécuriser » | « Utiliser RSA-OAEP ; e = 65537 n'aurait pas suffi seul. Le padding est la vraie protection. » |

## 3. Structure gagnante (à respecter, environ 1 page par challenge)

```
1. Résumé en 2 lignes : quelle faiblesse, quelle attaque, quel flag.
2. Reconnaissance : ce qu'on a observé (valeurs, sorties d'outils) → ce qu'on en a déduit.
3. Vulnérabilité : la cause racine + POURQUOI c'est exploitable (équation ou pseudo-code).
4. Exploitation : étapes numérotées, extrait de code clé commenté, sortie obtenue.
5. Impasses : ce qui n'a pas marché et pourquoi (court).
6. Remédiation : ce que le développeur aurait dû faire.
```

## 4. Vocabulaire précis : les mots qui montrent la maîtrise

Utilise le **terme exact**, cela signale immédiatement la compétence :

- Crypto : *malléabilité*, *padding PKCS#7*, *oracle*, *vecteur d'initialisation (IV)*, *nonce*, *construction de Merkle-Damgård*,
  *état interne*, *sous-groupe d'ordre friable*, *théorème des restes chinois*, *identité de Bézout*, *fraction continue / réduites*,
  *keystream*, *two-time pad*, *crib*, *indice de coïncidence*.
- Reverse : *convention d'appel System V* (rdi, rsi, rdx…), *flag ZF*, *saut conditionnel*, *binaire strippé*, *PIE / ASLR*,
  *PLT/GOT*, *table de dispatch*, *exécution symbolique*, *solveur SMT*, *pclntab* (Go), *métadonnées CIL* (.NET), *bytecode Dalvik*,
  *instrumentation dynamique*, *hook*.

**Attention** : un mot mal utilisé fait plus de dégâts que pas de mot du tout. N'emploie que ceux que tu sais définir (→ `quiz.md`).

## 5. Ce qui trahit un copier-coller ou un texte IA (à éviter absolument)

- Une intro générique sur l'histoire de RSA ou d'AES. Le jury connaît : va droit aux données du challenge.
- Des formules sans les valeurs du challenge. Mets au moins une valeur réelle (tronquée) : `n = 0xc3a1…9f (2048 bits)`.
- Un script sans commentaire ni explication du *pourquoi*.
- Des noms d'outils sans dire **ce que l'outil a fait** (« RsaCtfTool a trouvé » → « RsaCtfTool a appliqué Wiener car… »).
- Des incohérences : un flag ou des valeurs qui ne correspondent pas au fichier donné, un outil cité mais jamais utilisé.
- Un style uniforme et lisse sur 10 write-ups : garde ta voix, tes observations, tes erreurs.

## 6. Si le jury te pose une question à l'oral

1. **Reformule** la question (tu gagnes du temps et tu montres que tu as compris).
2. Réponds par **l'intuition** en une phrase.
3. Donne **l'équation ou le mécanisme**.
4. Relie à **ton challenge** (« dans notre cas, c'était… »).
5. Si tu ne sais pas : « Je ne suis pas sûr, mais voici comment je le vérifierais : … ». C'est bien mieux que d'inventer.

## 7. Phrases-modèles (à adapter, jamais à réciter)

- « La faiblesse ne vient pas de l'algorithme, mais de son **utilisation** : … »
- « Le point clé, c'est que **nous contrôlons** … et que le serveur **nous révèle** … »
- « Cela réduit le problème de … à … , qui est facile parce que … »
- « Nous avons validé l'hypothèse avant de soumettre, car nous n'avions que 10 tentatives : … »
- « En production, la correction est … ; une correction naïve comme … ne suffirait pas parce que … »
