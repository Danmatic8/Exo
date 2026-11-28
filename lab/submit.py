#!/usr/bin/env python3
"""Soumission de flags pour le lab — simule la plateforme de la finale.

    python lab/submit.py c01_rotten "CONGO{...}"     # soumettre un flag
    python lab/submit.py --score                      # tableau des scores
    python lab/submit.py --reset                      # remettre le score à zéro

Règles reproduites : 10 tentatives maximum par challenge, points selon la difficulté,
heure de résolution enregistrée (pour mesurer ta vitesse).
Les tentatives sont stockées dans challenges/.attempts.json (régénérer le lab les efface).
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.environ.get("LAB_OUT", os.path.join(HERE, "challenges"))
ANSWERS = os.path.join(OUT, ".answers.json")
ATTEMPTS = os.path.join(OUT, ".attempts.json")
MAX_TRIES = 10

sys.path.insert(0, HERE)
from gen_challenges import STATEMENTS  # noqa: E402


def load(path, default):
    return json.load(open(path, encoding="utf-8")) if os.path.exists(path) else default


def save(data):
    with open(ATTEMPTS, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)


def score(state):
    total, solved = 0, 0
    print(f"\n{'Challenge':<22} {'Titre':<28} {'Pts':>4}  {'Essais':>6}  Statut")
    print("-" * 80)
    for name, (title, _, pts, _, _, _, _) in STATEMENTS.items():
        s = state.get(name, {"tries": 0})
        if s.get("solved"):
            status, total, solved = f"OK ({s['solved'][11:16]})", total + pts, solved + 1
        elif s["tries"] >= MAX_TRIES:
            status = "BLOQUÉ"
        else:
            status = "-"
        print(f"{name:<22} {title:<28} {pts:>4}  {s['tries']:>3}/{MAX_TRIES}  {status}")
    print("-" * 80)
    print(f"Score : {total} points — {solved}/{len(STATEMENTS)} challenges résolus\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("challenge", nargs="?", help="nom du dossier, ex : c01_rotten (ou juste c01)")
    ap.add_argument("flag", nargs="?")
    ap.add_argument("--score", action="store_true")
    ap.add_argument("--reset", action="store_true")
    a = ap.parse_args()

    if not os.path.exists(ANSWERS):
        sys.exit("Lab non généré : lance d'abord  python lab/gen_challenges.py")
    answers = load(ANSWERS, {})
    state = load(ATTEMPTS, {})

    if a.reset:
        save({})
        print("Score remis à zéro.")
        return
    if a.score or not a.challenge:
        score(state)
        return
    if not a.flag:
        ap.error("donne le flag entre guillemets : submit.py c01_rotten \"CONGO{...}\"")

    # accepte « c01 » comme raccourci de « c01_rotten »
    names = [n for n in answers if n == a.challenge or n.startswith(a.challenge + "_")]
    if len(names) != 1:
        sys.exit(f"Challenge inconnu : {a.challenge}. Liste : python lab/submit.py --score")
    name = names[0]
    s = state.setdefault(name, {"tries": 0})

    if s.get("solved"):
        print(f"Déjà résolu à {s['solved'][11:16]}. Passe au suivant !")
        return
    if s["tries"] >= MAX_TRIES:
        sys.exit("BLOQUÉ : 10 tentatives utilisées. En finale, ce challenge serait perdu. "
                 "(Pour t'entraîner quand même : régénère le lab.)")

    flag = a.flag.strip()
    if not (flag.startswith("CONGO{") and flag.endswith("}")):
        # comme sur une vraie plateforme, un format invalide n'est pas compté… mais en finale, méfie-toi
        sys.exit("Format invalide (attendu : CONGO{...}). Tentative NON comptée — vérifie les guillemets.")

    s["tries"] += 1
    pts = STATEMENTS[name][2]
    if flag == answers[name]["flag"]:
        s["solved"] = datetime.datetime.now().isoformat(timespec="seconds")
        print(f"\n  ✅ CORRECT !  +{pts} points  ({name}, tentative {s['tries']}/{MAX_TRIES})\n")
        print("  → Maintenant : remplis ton journal (comprendre/journal/) en expliquant l'attaque en 3 phrases.")
    else:
        left = MAX_TRIES - s["tries"]
        print(f"\n  ❌ Incorrect. Il te reste {left} tentative(s) sur ce challenge.\n")
        print("  → Vérifie : majuscules/minuscules, 0/O, 1/l, espaces, retour à la ligne copié.")
    save(state)


if __name__ == "__main__":
    main()
