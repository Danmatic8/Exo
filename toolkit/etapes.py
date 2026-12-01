"""Journal des étapes : quand un outil trouve un flag, il écrit COMMENT il l'a trouvé.

Chaque outil du toolkit (decode, rsa_attack, classical, xor_attack) remplit un objet
`Etapes` pendant qu'il travaille. Dès qu'un flag CONGO{...} sort, le journal est
ajouté à la fin de `ETAPES.md`, à côté du fichier analysé :

    lab/challenges/c14_layers/mystery.txt  ->  lab/challenges/c14_layers/ETAPES.md

Contenu de chaque entrée :
  * la commande lancée et le flag ;
  * chaque étape : ce que l'outil a fait, POURQUOI ça marche (comment la reconnaître),
    et la commande pour la refaire À LA MAIN ;
  * une checklist de questions pour écrire le write-up avec tes propres mots.

⚠️ C'est une trace machine, pas un write-up. Le jury annule les write-ups copiés sans
compréhension : refais les commandes « à la main », puis rédige avec docs/04-template-writeup.md.

Variables d'environnement :
    CTF_ETAPES_DIR=dossier   écrire ETAPES.md ailleurs (ex : finale/notes)
    CTF_NO_ETAPES=1          ne rien écrire
"""
from __future__ import annotations

import datetime as _dt
import os
import shlex
import sys

NOM_FICHIER = "ETAPES.md"

QUESTIONS_COMMUNES = [
    "Qu'est-ce qui, dans le fichier ou l'énoncé, t'a mis sur cette piste ?",
    "Refais chaque commande « à la main » ci-dessus : obtiens-tu le même flag ?",
    "Quelle est la faiblesse exploitée, en une phrase (sans jargon d'outil) ?",
    "Comment le concepteur aurait-il dû faire pour que ce soit sûr ?",
]


def apercu(data, n: int = 80) -> str:
    """Début lisible d'une valeur (octets, texte ou entier) pour le journal."""
    if isinstance(data, int):
        s = str(data)
        return s if len(s) <= n else f"{s[:n]}… ({data.bit_length()} bits)"
    if isinstance(data, bytes):
        s = data.decode("latin-1")
        s = "".join(c if c.isprintable() else "." for c in s)
    else:
        s = str(data).replace("\n", " ")
    return s if len(s) <= n else s[:n] + "…"


def _commande() -> str:
    script = sys.argv[0]
    try:
        script = os.path.relpath(script)
    except ValueError:  # autre lecteur sous Windows
        pass
    return "python " + " ".join(shlex.quote(a) for a in [script, *sys.argv[1:]])


class Etapes:
    def __init__(self, outil: str, source: str | None = None):
        self.outil = outil
        self.source = source
        self.commande = _commande()
        self.etapes: list[dict] = []
        self.questions: list[str] = []

    def etape(self, titre: str, pourquoi: str = "", main: str | None = None, resultat=None):
        """Ajoute une étape. `main` = commande pour la refaire à la main, `resultat` = aperçu."""
        self.etapes.append({"titre": titre, "pourquoi": pourquoi, "main": main,
                            "resultat": None if resultat is None else apercu(resultat)})

    def question(self, q: str):
        """Question spécifique à cette attaque, ajoutée à la checklist du write-up."""
        self.questions.append(q)

    # ------------------------------------------------------------------ sortie
    def markdown(self, flags: list[str]) -> str:
        quand = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
        cible = os.path.basename(self.source) if self.source else "(entrée en ligne de commande)"
        out = [
            "---", "",
            f"## {quand} · {self.outil} · {cible}", "",
            f"**Commande lancée :** `{self.commande}`  ",
            f"**Flag :** `{', '.join(flags)}`", "",
            "### Étapes suivies par l'outil", "",
        ]
        for i, e in enumerate(self.etapes, 1):
            out.append(f"{i}. **{e['titre']}**")
            if e["pourquoi"]:
                out.append(f"   - pourquoi : {e['pourquoi']}")
            if e["main"]:
                main = e["main"].replace("FICHIER", self.source) if self.source else e["main"]
                out.append(f"   - à la main : `{main}`")
            if e["resultat"]:
                out.append(f"   - résultat : `{e['resultat']}`")
        out += ["", "### Pour ton write-up (avec TES mots, pas en copiant ce fichier)", ""]
        out += [f"- [ ] {q}" for q in self.questions + QUESTIONS_COMMUNES]
        out += ["", "> Trace générée automatiquement par le toolkit : matière première, pas un write-up.", ""]
        return "\n".join(out)

    def dossier(self) -> str:
        if os.environ.get("CTF_ETAPES_DIR"):
            return os.environ["CTF_ETAPES_DIR"]
        if self.source:
            return os.path.dirname(os.path.abspath(self.source))
        return os.getcwd()

    def flag(self, flags) -> str | None:
        """À appeler quand un flag est trouvé : écrit le journal et renvoie son chemin."""
        flags = sorted(set(flags or []))
        if not flags or os.environ.get("CTF_NO_ETAPES"):
            return None
        texte = self.markdown(flags)
        for d in (self.dossier(), os.getcwd()):
            chemin = os.path.join(d, NOM_FICHIER)
            try:
                os.makedirs(d, exist_ok=True)
                with open(chemin, "a", encoding="utf-8") as fh:
                    fh.write(texte)
            except OSError:
                continue
            print(f"[i] étapes documentées -> {chemin}")
            return chemin
        print("[!] impossible d'écrire ETAPES.md (droits ?) ; définis CTF_ETAPES_DIR")
        return None
