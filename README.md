# CTF-Training  pipeline Crypto + Reverse pour la finale CongoCTF 2026

Finale : **8 et 9 décembre 2026, ANSSI Brazzaville**. Jeopardy 100 % **Cryptographie + Reverse Engineering**.
Guide officiel : `doucument/guide-participation.pdf`.

## ⚠️ Tout se fait dans Ubuntu (WSL), pas dans PowerShell

| Invite affichée | Terminal | Pour le CTF ? |
|---|---|---|
| `PS C:\...>` | PowerShell (Windows) | ❌ les commandes ci-dessous n'y marchent pas |
| `sanctifier@...$` | Ubuntu (WSL) | ✅ |
| `(ctf-venv) sanctifier@...$` | Ubuntu + Python du CTF activé | ✅ idéal |

Pour ouvrir Ubuntu : tape `wsl` dans PowerShell, ou menu Démarrer → « Ubuntu ».

## 1. Installation (une seule fois)

```bash
cd /mnt/c/Users/DELL/Desktop/CTF-Training
bash setup/setup-wsl.sh            # 20-40 min : outils, venv ~/ctf-venv, alias. Demande le mot de passe Linux (sudo).
```

Puis **ferme et rouvre le terminal Ubuntu** (pour charger les alias), et vérifie :

```bash
ctf                                # active le venv + va dans le dossier
python -m pytest -q tests/         # doit afficher « 20 passed »
python lab/gen_challenges.py       # génère le lab (nouveaux flags à chaque fois — efface le score)
bash lab/build_reverse.sh          # compile les challenges reverse
```

## 2. À chaque session

```bash
wsl                                # seulement si tu es dans PowerShell
ctf                                # l'invite doit commencer par (ctf-venv)
```

## 3. Résoudre un challenge

```bash
cat lab/challenges/README.md                     # liste des challenges (ordre conseillé en bas)
cat lab/challenges/c01_rotten/README.md          # énoncé
python toolkit/triage.py lab/challenges/c01_rotten/   # (optionnel) triage automatique
python lab/submit.py c01 "CONGO{...}"            # soumettre — flag ENTRE GUILLEMETS, 10 essais max
python lab/submit.py --score                     # tableau des scores
```

Puis : journal (`comprendre/journal/`) + grille (`comprendre/grille-auto-evaluation.md`).
Ne pas ouvrir `lab/challenges/.answers.json` ni `lab/.sources/` : ce sont les solutions.

## Dépannage

| Message | Cause | Solution |
|---|---|---|
| `ctf : The term 'ctf' is not recognized…` | tu es dans PowerShell | tape `wsl`, puis `ctf` |
| `ctf: command not found` (dans Ubuntu) | alias pas encore chargé | `source ~/.bashrc` puis `ctf` (ou relancer le setup) |
| `…pyenv-win/shims/python: /bin/sh^M: bad interpreter` | Ubuntu utilise le Python de Windows | `ctf` (ou `source ~/ctf-venv/bin/activate`), ou utilise `python3` |
| `[sudo] password for sanctifier` | mot de passe **Linux** (pas Windows), invisible quand on tape | oublié ? dans PowerShell : `wsl -d Ubuntu -u root passwd sanctifier` |
| `ModuleNotFoundError: No module named 'Crypto'` | venv non activé | `ctf` |
| `[!] absents des dépôts apt : radare2` | normal sur Ubuntu 22.04 | rien à faire (optionnel, Ghidra suffit) |
| `Permission denied` en régénérant le lab | un terminal est ouvert dans un dossier du lab | `cd` à la racine puis relancer |

## Arborescence

```
docs/
  00-strategie-competition.md   règles, tactique d'équipe, pipeline en 7 étapes   <- LIRE EN PREMIER
  01-methodologie-crypto.md     arbre de décision crypto (RSA, AES, hash, ECC, DH, classique)
  02-methodologie-reverse.md    arbre de décision reverse (ELF, Go, .NET, APK, pyc, VM, anti-debug)
  03-plan-entrainement.md       planning jour par jour jusqu'au 7/12 + ressources
  04-template-writeup.md        modèle de write-up (obligatoire pour le top 10)
comprendre/                     COMPRÉHENSION + JURY : fiches par attaque, grille d'auto-évaluation, quiz oral, journal
  00-convaincre-le-jury.md      ce que le jury cherche, structure, vocabulaire, pièges « texte IA »
  grille-auto-evaluation.md     niveau 0 à 3 par notion, avec preuve (à mettre à jour chaque soir)
  crypto/  reverse/             fiches : intuition, maths, reconnaissance, erreurs, phrase jury, auto-test
  quiz.md                       40 questions type oral, réponses cachées
  journal/MODELE-journal.md     journal quotidien (matière première des write-ups)
toolkit/
  triage.py                     POINT D'ENTRÉE : identifie le fichier, cherche le flag, donne la checklist
  crypto/rsa_attack.py          10 attaques RSA automatiques (petit e, Håstad, module commun, Wiener, Fermat...)
  crypto/xor_attack.py          XOR un octet / clé répétée / crib
  crypto/classical.py           César, Atbash, Affine, Vigenère (IC + Kasiski + chi²)
  crypto/decode.py              décodeur récursif (base64/32/58/85, hex, zlib, rot, morse...)
  crypto/aes_attacks.py         ECB byte-at-a-time, padding oracle (déchiffrer ET forger), bitflip CBC
  crypto/hash_ext.py            length extension MD5/SHA1/SHA256/SHA512 (remplace hashpump)
  crypto/ecdsa_nonce.py         nonce réutilisé ou connu -> clé privée
  crypto/dlog.py                Pohlig-Hellman + BSGS (DH faible)
  reverse/z3_template.py        équations -> flag
  reverse/angr_template.py      exécution symbolique
  reverse/ptrace_hook.c         anti-debug + espion strcmp/memcmp (LD_PRELOAD)
  reverse/frida_hook.js         hooks dynamiques (natif + Android)
  reverse/unicorn_template.py   émuler une fonction isolée
  reverse/vm_template.py        désassembleur/émulateur de VM maison (+ mode symbolique Z3)
  reverse/patch.py              patch par motif / offset / adresse virtuelle
lab/
  gen_challenges.py             20 challenges calqués sur les épreuves types du guide
  servers.py                    services réseau locaux (ECB, padding oracle, hash ext)
  submit.py                     soumission des flags (10 essais max) + tableau des scores
setup/setup-wsl.sh              installation complète de l'environnement (Ubuntu/WSL)
tests/test_pipeline.py          génère un lab temporaire et vérifie que chaque outil trouve le flag
```

## Pipeline (pour chaque challenge)

`LIRE → triage → hypothèse (docs/01, 02) → outil auto → manuel (templates) → vérifier → soumettre → noter`

> ⚠️ 10 tentatives max par flag. Un write-up généré par IA sans compréhension est annulé.
> Pendant la finale, « aucune aide extérieure » : demande aux organisateurs si les assistants IA sont autorisés.
