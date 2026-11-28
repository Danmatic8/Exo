# 00 — Stratégie de compétition (finale CongoCTF, 8 et 9 décembre 2026)

> Format : jeopardy, **100 % Crypto + Reverse**, environ 14 h sur 2 jours, VPN WireGuard,
> **10 tentatives max par challenge**, first blood +20 %, scoreboard gelé à 16 h le jour 2,
> write-ups obligatoires sous 72 h pour le top 10.

## 1. Règles qui changent la façon de jouer

| Règle | Conséquence tactique |
|---|---|
| 10 tentatives par flag | Ne **jamais** soumettre un flag « pour voir ». Vérifie d'abord le format `CONGO{...}`, les caractères ambigus (`0/O`, `1/l`), les espaces et les retours à la ligne. |
| First blood +20 % | Les challenges faciles rapportent plus au début. Pendant la **1re heure**, on fait un balayage rapide de tout ce qui est facile. |
| Write-up obligatoire, **un texte IA sans compréhension = flag annulé** | Note tes étapes **pendant** la résolution (`notes.md` par challenge). Tu dois pouvoir réexpliquer chaque attaque sans outil. |
| Aucune aide extérieure | Pas de forums ni de réseaux sociaux. **Un assistant IA pendant l'épreuve peut être considéré comme une aide extérieure** : demande la règle exacte aux organisateurs **avant** la finale. Ton toolkit et tes notes, préparés à l'avance, restent ton travail. |
| Attaque de l'infra = disqualification | **Pas de nmap agressif, pas de fuzzing massif** des services. Un oracle de padding envoie environ 4 000 requêtes par bloc : c'est normal, mais ajoute un petit `sleep` si le serveur rame et ne parallélise pas à outrance. |

## 2. Organisation d'équipe (1 à 4 joueurs)

- **Rôles** : un pôle crypto (maths/Python), un pôle reverse (Ghidra/gdb). Si vous êtes 3 ou 4, un « flex » prend les faciles des deux catégories et tient le tableau de suivi.
- **Tableau de suivi partagé** (un simple fichier ou un tableau papier) : challenge, points, qui est dessus, statut, temps passé, tentatives utilisées.
- **Règle des 45 minutes** : sans progrès concret après 45 min, on écrit un résumé de 3 lignes dans les notes et on passe la main ou on change de challenge. Un regard neuf débloque souvent en 10 min.
- **Revue avant soumission** : un 2e joueur relit le flag quand il reste moins de 5 tentatives.

## 3. Déroulé type d'une journée

| Moment | Action |
|---|---|
| T-30 min | VPN WireGuard testé, `ctf` (venv activé), Ghidra ouvert, `triage` prêt, un dossier par challenge |
| H+0 → H+1 | Télécharger **tout**. Lancer `triage` sur **tout**. Résoudre les faciles (first blood). |
| H+1 → fin | Trier par ratio points / difficulté perçue. Les « Extrêmement difficile » en binôme. |
| Toutes les 2 h | Pause de 5 min, sauvegarde des notes, point d'équipe de 2 min |
| Jour 2, avant 16 h | Le scoreboard gèle : les flags trouvés après restent comptés (à confirmer) mais vous ne verrez plus les autres. Finissez ce qui est presque fini. |
| Soir J2 → J+3 | Write-ups (modèle : `04-template-writeup.md`) |

## 4. Pipeline de résolution (pour **chaque** challenge)

```
1. LIRE      énoncé + titre + points + nom des fichiers. Le titre est un indice dans 80 % des cas.
2. TRIAGE    python toolkit/triage.py fichiers/      -> type, flag en clair ?, checklist
3. HYPOTHÈSE quelle primitive ? quelle faiblesse classique ? (docs/01 et docs/02)
4. OUTIL     lancer l'outil auto correspondant (rsa_attack, xor_attack, decode, ltrace...)
5. MANUEL    si l'outil échoue : lire le code, Ghidra, écrire solve.py à partir des templates
6. VÉRIFIER  le flag a-t-il un sens (mots leet) ? Le binaire affiche-t-il « Correct » avec ?
7. SOUMETTRE puis écrire 5 lignes dans notes.md TOUT DE SUITE (le write-up en dépend)
```

Arborescence conseillée pendant la finale :

```
finale/
  crypto-rsa-baby/   (fichiers d'origine, intouchés)
    solve.py
    notes.md         <- étapes, commandes, impasses (sert au write-up)
```
