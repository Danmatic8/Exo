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

Outils experts en plus (sans sudo, ~400 Mo ; `--sage` ~5 Go avec Docker Desktop lancé ; `--cado` ~30 min de compilation) :

```bash
bash setup/setup-experts.sh --sage --cado
```

| Alias | Outil | Pour |
|---|---|---|
| `cyberchef` | CyberChef hors-ligne (`C:\Users\<toi>\ctf-tools`) | décodages / XOR à la main, sans Internet (infra de la finale isolée) |
| `sage` | SageMath (Docker) | Coppersmith, LLL, courbes elliptiques, logarithme discret |
| `cado N` | cado-nfs | factoriser un n RSA de 200 à 400 bits |
| `xortool` | xortool | longueur de clé + clé XOR |
| `floss` | FLOSS (Mandiant) | chaînes obfusquées / construites à l'exécution dans un binaire |
| `capa` | capa (Mandiant) | ce que fait un binaire (constantes crypto, anti-debug…) |
| `diec` / `die` | Detect It Easy | packer, compilateur, langage d'un binaire |
| `dnspy` | dnSpyEx | décompiler et déboguer du .NET |
| `apktool` | apktool | ressources et smali d'un APK (complète jadx) |
| (Python) | `owiener`, `lief`, `pefile`, `dnfile`, `ropper` | Wiener, analyse / patch ELF-PE-.NET, gadgets |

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

Quand un script trouve un flag, il écrit `ETAPES.md` à côté du fichier : la voie suivie, pourquoi elle marche,
et les commandes pour la refaire à la main. Procédure complète : `docs/05-tracer-la-voie-du-flag.md`.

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
| `[!] seulement N Go libres sur C:` | disque C: presque plein (le disque d'Ubuntu est dessus) | libérer de la place ; Docker : `docker system prune -a` puis compacter `docker_data.vhdx` (diskpart, `compact vdisk`) |
| `docker: … docs.docker.com/go/wsl2/` dans Ubuntu | intégration WSL de Docker désactivée | Docker Desktop → Settings → Resources → WSL integration → cocher Ubuntu |
| `Permission denied` en régénérant le lab | un terminal est ouvert dans un dossier du lab | `cd` à la racine puis relancer |

## Arborescence

```
docs/
  00-strategie-competition.md   règles, tactique d'équipe, pipeline en 7 étapes   <- LIRE EN PREMIER
  01-methodologie-crypto.md     arbre de décision crypto (RSA, AES, hash, ECC, DH, classique)
  02-methodologie-reverse.md    arbre de décision reverse (ELF, Go, .NET, APK, pyc, VM, anti-debug)
  03-plan-entrainement.md       planning jour par jour jusqu'au 7/12 + ressources
  04-template-writeup.md        modèle de write-up (obligatoire pour le top 10)
  05-tracer-la-voie-du-flag.md  quand un flag tombe : lire ETAPES.md, rejouer à la main, écrire le write-up
comprendre/                     COMPRÉHENSION + JURY : fiches par attaque, grille d'auto-évaluation, quiz oral, journal
  00-convaincre-le-jury.md      ce que le jury cherche, structure, vocabulaire, pièges « texte IA »
  grille-auto-evaluation.md     niveau 0 à 3 par notion, avec preuve (à mettre à jour chaque soir)
  crypto/  reverse/             fiches : intuition, maths, reconnaissance, erreurs, phrase jury, auto-test
  quiz.md                       40 questions type oral, réponses cachées
  journal/MODELE-journal.md     journal quotidien (matière première des write-ups)
toolkit/
  triage.py                     POINT D'ENTRÉE : identifie le fichier, cherche le flag, donne la checklist
  etapes.py                     journal ETAPES.md : chaque flag trouvé -> étapes, pourquoi, commandes à la main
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
setup/setup-experts.sh          outils experts en plus : CyberChef, Sage, cado-nfs, FLOSS, capa, DIE, dnSpyEx, apktool
tests/test_pipeline.py          génère un lab temporaire et vérifie que chaque outil trouve le flag
```

## Pipeline (pour chaque challenge)

`LIRE → triage → hypothèse (docs/01, 02) → outil auto → manuel (templates) → vérifier → ETAPES.md rejoué à la main → soumettre → noter`

> ⚠️ 10 tentatives max par flag. Un write-up généré par IA sans compréhension est annulé.
> Pendant la finale, « aucune aide extérieure » : demande aux organisateurs si les assistants IA sont autorisés.
