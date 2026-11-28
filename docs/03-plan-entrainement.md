# 03 — Plan d'entraînement (du 23 novembre au 7 décembre 2026)

Il reste **15 jours** avant la finale du 8 décembre. Si tu n'as qu'une semaine, fais les jours marqués ★.
Rythme : environ 3 h par jour. **Règle d'or : pour chaque challenge résolu, écris un mini write-up de 5 lignes.**
Pas de write-up = pas acquis (et le jury annule les write-ups non compris).

## À propos des ressources que tu as trouvées

- **Crypto-Cat/CTF** (GitHub) : excellente source. Ce sont des write-ups organisés par CTF et par catégorie, avec des vidéos YouTube associées. Concentre-toi uniquement sur les dossiers **crypto** et **rev** (ignore pwn et web pour cette finale). Méthode : lis l'énoncé, essaie 20 min seul, puis lis le write-up.
- **Hacker101 CTF** : c'est presque uniquement du **web** (XSS, SQLi, IDOR). **Ce n'est pas au programme** de la finale CongoCTF (100 % crypto + reverse). Ne lui consacre pas de temps maintenant.
- Ressources à forte valeur pour **ta** finale :
  - **CryptoHack** (cryptohack.org) : LA référence crypto, progressive (RSA, AES, ECC, DH). Priorité n°1.
  - **root-me.org** (en français) : catégories *Cryptanalyse* et *Cracking*.
  - **picoCTF gym** (play.picoctf.org) : filtre *Cryptography* et *Reverse Engineering*, du facile au moyen.
  - **crackmes.one** : crackmes de niveau 1 à 3 pour la vitesse en Ghidra.
  - **pwn.college**, module *Reverse Engineering*.
  - **Cryptopals** (sets 1 à 3) : écrire soi-même ECB byte-at-a-time, padding oracle, CTR.

## Planning

| Jour | Date | Thème | À faire |
|---|---|---|---|
| ★ J1 | lun. 23/11 | Environnement | `bash setup/setup-wsl.sh`, `pytest tests/`, `python lab/gen_challenges.py`, `bash lab/build_reverse.sh`. Ghidra qui s'ouvre, gdb + pwndbg qui marchent. |
| ★ J2 | mar. 24/11 | Crypto classique + encodages | Lab c01, c02, c10, c14 **sans regarder le code du toolkit**, puis avec. CryptoHack « Introduction » + « General ». |
| ★ J3 | mer. 25/11 | RSA 1 | Lab c03, c05, c11, c12, c13. CryptoHack RSA « Starter » + « Primes Part 1 ». Refaire le module commun **à la main** sur papier. |
| J4 | jeu. 26/11 | RSA 2 + Sage | Installer Sage (Docker). Fuite de `dp`, Coppersmith (CryptoHack « Padding » / « Public Exponent »). |
| ★ J5 | ven. 27/11 | AES | Lab c04 (ECB) et c07 (padding oracle) **en écrivant le client pwntools toi-même**. Cryptopals set 2 (#12, #13, #16), set 3 (#17). |
| J6 | sam. 28/11 | Hash, DH, ECDSA | Lab c06, c08, c09. CryptoHack « Diffie-Hellman » + « Elliptic Curves » (starter). |
| ★ J7 | dim. 29/11 | **CTF blanc n°1 (4 h)** | Régénère le lab avec de nouveaux flags et chronomètre-toi sur les 14 crypto. Note le temps de chacun. |
| ★ J8 | lun. 30/11 | Reverse 1 : bases | Lab r01, r02, r04. Ghidra : 5 crackmes.one niveau 1. Maîtriser `ltrace`, gdb, patch. |
| ★ J9 | mar. 01/12 | Reverse 2 : Z3 / angr | Lab r07 avec Z3 **et** avec angr. picoCTF reverse moyen (3 challenges). |
| J10 | mer. 02/12 | Reverse 3 : formats | .pyc (lab r03), .NET (ILSpy sur un crackme .NET), APK (jadx sur un crackme Android), Go (un binaire Go perso avec `go build`, puis GoReSym). |
| J11 | jeu. 03/12 | Reverse 4 : dynamique | Frida sur un binaire Linux (hook de `strcmp`), Unicorn template, lab r10 (VM) avec `vm_template.py`. |
| ★ J12 | ven. 04/12 | Crypto-Cat | 6 challenges crypto + rev d'un CTF récent de son dépôt, en conditions réelles. |
| ★ J13 | sam. 05/12 | **CTF blanc n°2 (6 h)** | En équipe, avec les vrais rôles : lab complet régénéré + 4 challenges inconnus pris sur picoCTF/root-me. Tableau de suivi, règle des 45 min. |
| J14 | dim. 06/12 | Write-ups | Rédiger 3 write-ups complets au format `04-template-writeup.md` (entraînement à l'exercice noté). |
| J15 | lun. 07/12 | Repos actif | Relire `docs/01` et `docs/02`. Vérifier le PC : batterie, chargeur, WireGuard installé, tout fonctionne **hors-ligne**. Dormir. |

## Vérifier que tu as le niveau

Tu es prêt si, **sans aide**, tu sais :
- expliquer au tableau pourquoi Bézout casse le module commun, et pourquoi `k` réutilisé révèle `d` ;
- écrire de mémoire la boucle de l'ECB byte-at-a-time ;
- expliquer pourquoi le padding oracle ne nécessite jamais la clé ;
- trouver la fonction de check d'un binaire strippé en moins de 10 min dans Ghidra ;
- passer d'un pseudo-code Ghidra à un script Z3 qui marche en moins de 20 min ;
- neutraliser un `ptrace` de trois façons différentes.
