#!/usr/bin/env python3
"""TRIAGE — première commande à lancer sur TOUT fichier de challenge.

    python triage.py fichier [fichier2 ...]
    python triage.py dossier_du_challenge/
    python triage.py --deep binaire          # + FLOSS et capa (10-60 s)

Ce que ça fait (en < 2 secondes, sans rien exécuter du binaire) :
  1. identifie le type réel (magic bytes, pas l'extension) : ELF, PE, .NET, APK, DEX, JAR/class,
     .pyc (+ version Python), Go, UPX, ZIP/gzip/7z, PNG/JPEG/PDF, texte, données chiffrées...
  2. cherche le flag en clair (ASCII, UTF-16LE, inversé, en pile/stack-strings simples)
  3. mesure l'entropie (>7.5 = chiffré/compressé/packé)
  4. pour du texte : détecte des paramètres RSA/DH/ECDSA et lance le décodeur magique
  5. binaires : Detect It Easy (diec) si installé ; avec --deep : FLOSS (PE) + capa (ELF/PE)
  6. imprime la CHECKLIST des prochaines actions pour ce type précis

Rien n'est envoyé sur le réseau. Le binaire n'est jamais exécuté (diec, FLOSS et capa
l'analysent statiquement). Un outil externe absent est simplement ignoré.
"""
from __future__ import annotations

import glob
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from common import entropy, find_flags, printable_ratio  # noqa: E402

sys.stdout.reconfigure(line_buffering=True)  # garde l'ordre avec les sous-processus lancés

C = {"g":"\033[92m", "y": "\033[93m", "r": "\033[91m", "b": "\033[94m", "x": "\033[0m"}
if os.name == "nt" and not os.environ.get("WT_SESSION"):
    C = {k: "" for k in C}


def say(color, msg):
    print(f"{C[color]}{msg}{C['x']}")


# Magic numbers .pyc -> version Python (les plus courants en CTF)
PYC_MAGIC = {
    3394: "3.7", 3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11", 3531: "3.12", 3571: "3.13",
    3379: "3.6", 3360: "3.5", 3310: "3.4", 62211: "2.7",
}


# ---------------------------------------------------------------- outils externes (setup-experts.sh)
# Les alias du shell ne sont pas visibles depuis Python : on cherche les vrais chemins.
TOOL_PATHS = {
    "diec": ["~/ctf-tools/die/diec.exe", "/mnt/*/Users/*/ctf-tools/die/diec.exe"],
    "floss": ["~/tools/floss/floss"],
    # capa : version Windows (la version Linux exige glibc >= 2.38, absente d'Ubuntu 22.04)
    "capa": ["~/ctf-tools/capa/capa.exe", "/mnt/*/Users/*/ctf-tools/capa/capa.exe"],
}


def find_tool(name: str) -> str | None:
    found = shutil.which(name) or shutil.which(name + ".exe")
    if found:
        return found
    for pat in TOOL_PATHS.get(name, []):
        for cand in sorted(glob.glob(os.path.expanduser(pat))):
            if os.access(cand, os.X_OK):
                return cand
    return None


def native_path(tool: str, path: str) -> str:
    """Un .exe Windows lancé depuis WSL veut un chemin Windows (C:\\...)."""
    if tool.endswith(".exe") and os.name != "nt" and shutil.which("wslpath"):
        try:
            return subprocess.run(["wslpath", "-w", os.path.abspath(path)], capture_output=True,
                                  text=True, timeout=10).stdout.strip() or path
        except Exception:
            pass
    return path


def run_tool(name: str, args: list[str], path: str, timeout: int = 120) -> str | None:
    """Lance un outil externe sur `path` ; None si absent, en échec ou trop long."""
    tool = find_tool(name)
    if not tool:
        return None
    try:
        r = subprocess.run([tool, *args, native_path(tool, path)], capture_output=True,
                           text=True, errors="replace", timeout=timeout)
    except (subprocess.TimeoutExpired, OSError) as exc:
        say("y", f"[{name}] ignoré : {exc.__class__.__name__}")
        return None
    return r.stdout or r.stderr or ""


def show(name: str, out: str, max_lines: int = 25):
    lines = [ln.rstrip() for ln in out.splitlines() if ln.strip()]
    say("y", f"[{name}]")
    for ln in lines[:max_lines]:
        print(f"    {ln}")
    if len(lines) > max_lines:
        print(f"    ... ({len(lines) - max_lines} lignes de plus : relance l'outil à la main)")
    flags = find_flags(out)
    if flags:
        say("r", f"[FLAG? via {name.split()[0]}] {set(flags)}")


def external_analysis(tags: list[str], path: str, deep: bool):
    """diec sur tout binaire ; FLOSS (PE) et capa (ELF/PE) seulement avec --deep (plus lents)."""
    if not any(t.startswith(("ELF", "PE", "Mach-O", "données binaires")) for t in tags):
        return
    out = run_tool("diec", [], path, timeout=60)
    if out:
        show("diec : compilateur / packer / langage", out, 12)
    if not deep:
        if find_tool("floss") or find_tool("capa"):
            say("b", "  (relance avec --deep pour FLOSS + capa : chaînes cachées et capacités du binaire)")
        return
    if any(t.startswith("PE") for t in tags):
        out = run_tool("floss", ["-q", "--no", "static"], path, timeout=300)
        if out is not None:
            show("floss : chaînes décodées / construites sur la pile", out or "(aucune)", 30)
    if any(t.startswith(("ELF", "PE")) for t in tags):
        out = run_tool("capa", [], path, timeout=300)
        if out is not None:
            # saute le 1er tableau (empreintes md5/sha) : l'utile commence à ATT&CK / MBC / Capability
            lines = out.splitlines()
            start = next((i - 1 for i, ln in enumerate(lines) if "ATT&CK Tactic" in ln or "MBC Objective" in ln
                          or "Capability" in ln), 0)
            show("capa : ce que fait le binaire (crypto, anti-debug...)", "\n".join(lines[max(start, 0):]), 60)


def strings(data: bytes, n: int = 5):
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % n, data):
        yield m.group().decode()


def utf16_strings(data: bytes, n: int = 5):
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % n, data):
        yield m.group().decode("utf-16le")


def identify(data: bytes, path: str) -> list[str]:
    tags = []
    h = data[:64]
    if h.startswith(b"\x7fELF"):
        bits = "64" if h[4] == 2 else "32"
        mach = struct.unpack("<H", h[18:20])[0]
        arch = {0x3E: "x86-64", 0x03: "x86", 0xB7: "aarch64", 0x28: "arm", 0x08: "mips", 0xF3: "riscv"}.get(mach, hex(mach))
        tags.append(f"ELF{bits} {arch}")
    elif h.startswith(b"MZ"):
        tags.append("PE (Windows)")
        if b"BSJB" in data or b"mscoree.dll" in data.lower() or b"_CorExeMain" in data:
            tags.append(".NET")
    elif h.startswith(b"dex\n"):
        tags.append("DEX (Android)")
    elif h.startswith(b"\xca\xfe\xba\xbe"):
        tags.append("Java .class" if h[4:6] == b"\x00\x00" else "Mach-O fat")
    elif h[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        tags.append("Mach-O")
    elif h.startswith(b"PK\x03\x04"):
        try:
            names = zipfile.ZipFile(path).namelist()
            if "AndroidManifest.xml" in names or any(n.endswith(".dex") for n in names):
                tags.append("APK (Android)")
            elif any(n.endswith(".class") for n in names):
                tags.append("JAR (Java)")
            else:
                tags.append(f"ZIP ({len(names)} fichiers)")
        except Exception:
            tags.append("ZIP (corrompu/chiffré ?)")
    elif h.startswith(b"\x1f\x8b"):
        tags.append("gzip")
    elif h.startswith(b"7z\xbc\xaf"):
        tags.append("7z")
    elif h.startswith(b"Rar!"):
        tags.append("RAR")
    elif h.startswith(b"\x89PNG"):
        tags.append("PNG")
    elif h.startswith(b"\xff\xd8\xff"):
        tags.append("JPEG")
    elif h.startswith(b"%PDF"):
        tags.append("PDF")
    elif len(h) >= 4 and h[2:4] == b"\r\n":
        magic = struct.unpack("<H", h[:2])[0]
        ver = PYC_MAGIC.get(magic)
        if ver or path.endswith(".pyc"):
            tags.append(f"Python bytecode .pyc (Python {ver or '?'} , magic {magic})")
    # marqueurs transverses
    if b"UPX!" in data[:4096] or b"UPX0" in data[:1024]:
        tags.append("UPX packé")
    if b"Go build ID" in data or b".gopclntab" in data or b"runtime.gopanic" in data:
        tags.append("Go")
    if b"rustc" in data or b"/rustc/" in data:
        tags.append("Rust")
    if b"PyInstaller" in data or b"pyi-windows-manifest" in data or b"_MEIPASS" in data:
        tags.append("PyInstaller")
    if b"Nuitka" in data:
        tags.append("Nuitka")
    if b"ptrace" in data:
        tags.append("utilise ptrace (anti-debug probable)")
    if b"libfrida" in data or b"frida" in data.lower():
        tags.append("détection Frida ?")
    if not tags:
        tags.append("texte" if is_text(data) else "données binaires inconnues")
    return tags


def is_text(data: bytes) -> bool:
    """Texte ASCII ou UTF-8 (accents compris) -> True."""
    if printable_ratio(data[:4096]) > 0.95:
        return True
    try:
        txt = data[:4096].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return sum(c.isprintable() or c in "\r\n\t" for c in txt) / max(len(txt), 1) > 0.95


CHECKLISTS = {
    "ELF": [
        "file + checksec : `file {f}; checksec --file={f}` (stripped ? PIE ? statique ?)",
        "identification fine : `diec {f}` (compilateur, packer, langage)",
        "ce que fait le binaire : `capa {f}` (constantes AES/RC4/base64, anti-debug, sockets...)",
        "chaînes intéressantes : `strings -n 6 {f} | less` / `rabin2 -z {f}`",
        "imports : `rabin2 -i {f}` (strcmp/memcmp => comparaison directe ; ptrace => anti-debug)",
        "lancer sous trace : `ltrace {f} AAAA` (affiche souvent le strcmp avec le vrai mot de passe !)",
        "`strace {f}` pour les fichiers/syscalls",
        "Ghidra : main -> fonction de vérification -> renomme les variables, retype les buffers",
        "si contraintes par caractère -> toolkit/reverse/z3_template.py ; si chemin succès/échec clair -> toolkit/reverse/angr_template.py",
        "si anti-debug ptrace -> toolkit/reverse/ptrace_hook.c (LD_PRELOAD) ou patch (toolkit/reverse/patch.py)",
        "gdb (pwndbg/gef) : break sur le strcmp/memcmp final et lire les registres (rdi/rsi)",
    ],
    "UPX": ["`upx -d f -o f.unpacked` ; si échec : magic 'UPX!' modifié -> restaurer avec toolkit/reverse/patch.py puis réessayer"],
    "Go": [
        "GoReSym : `GoReSym -t -d -p f > syms.json` puis script Ghidra pour renommer",
        "Ghidra 11+ gère nativement les binaires Go (laisser l'analyse Golang activée)",
        "fonctions utiles : main.main, main.* ; les strings Go ne sont PAS null-terminées (ptr+len)",
    ],
    "Rust": ["chercher les fonctions <crate>::main ; panics -> chemins de fichiers sources visibles dans strings"],
    ".NET": [
        "`dnspy` (dnSpyEx, dans ctf-tools) : ouvrir {f} -> code C# quasi identique à l'original",
        "liste des méthodes : python -c \"import dnfile;[print(m.Name) for m in dnfile.dnPE('{f}').net.mdtables.MethodDef]\"",
        "chercher les classes de validation, les tableaux d'octets, les appels Crypto (Aes, Rijndael)",
        "dnSpy permet de poser des breakpoints et de modifier/réécrire une méthode (Edit Method)",
        "obfusqué (ConfuserEx...) -> de4dot f.exe",
    ],
    "PE": [
        "`diec {f}` (packer / compilateur) ; `floss {f}` (chaînes obfusquées décodées) ; `capa {f}`",
        "Ghidra / IDA Free ; x64dbg pour le dynamique",
        "IsDebuggerPresent / CheckRemoteDebuggerPresent -> plugin ScyllaHide dans x64dbg",
        "si PyInstaller : pyinstxtractor.py puis décompiler le .pyc",
    ],
    "APK": [
        "`jadx-gui f.apk` : AndroidManifest.xml -> activité principale -> logique de vérification",
        "ressources : res/values/strings.xml, assets/, lib/*.so (natif -> Ghidra)",
        "`apktool d {f}` pour smali + ressources brutes",
        "clé AES en dur + tableau d'octets -> déchiffrer en Python (pycryptodome)",
        "dynamique : Frida sur émulateur (frida -U -f com.pkg -l hook.js)",
    ],
    "DEX": ["`jadx-gui f.dex` ou `d2j-dex2jar` puis jd-gui"],
    "JAR": ["`jadx-gui f.jar` / CFR / Recaf ; JAR = zip : `unzip -l`"],
    "Java": ["`jadx-gui` ou `java -jar cfr.jar f.class`"],
    ".pyc": [
        "version <= 3.8 : `uncompyle6 f.pyc` ou `decompyle3`",
        "version >= 3.9 : `pycdc f.pyc` (Decompyle++) ; si incomplet : `pycdas f.pyc` (désassemblage)",
        "toujours possible : python3.X -c \"import dis,marshal;dis.dis(marshal.loads(open('f.pyc','rb').read()[16:]))\"",
        "ATTENTION : il faut la MÊME version mineure de Python pour marshal/dis (pyenv)",
    ],
    "PyInstaller": ["`python pyinstxtractor.py f` -> f_extracted/ -> décompiler le .pyc principal"],
    "ZIP": ["`unzip -l` ; chiffré -> `zip2john` + john/hashcat, ou attaque en clair connu `bkcrack`"],
    # {f} est remplacé par le chemin du fichier analysé. Chaque ligne = « SI condition : commande ».
    "texte": [
        "TOUJOURS : lire l'énoncé ET le fichier en entier (les indices sont dans les noms de variables)",
        "SI le fichier contient n =, e =, c = (RSA)  :  python toolkit/crypto/rsa_attack.py -f {f}",
        "SI base64 / hex / encodages empilés        :  python toolkit/crypto/decode.py -f {f}",
        "SI uniquement des lettres (César/Vigenère)  :  python toolkit/crypto/classical.py caesar -f {f}   (ou vigenere)",
        "SI RSA et rsa_attack ne trouve rien        :  `cado N` (n <= 400 bits) ; `sage` (Coppersmith si fuite de bits)",
        "SI p, g, A (DH) ou courbe elliptique        :  python toolkit/crypto/dlog.py ; sinon `sage` (discrete_log, E.order())",
        "SI hexadécimal / octets XORés              :  python toolkit/crypto/xor_attack.py {f} --hex   ;   `xortool`",
        "SI code source Python d'un serveur          :  identifier la primitive puis la faiblesse (docs/01-methodologie-crypto.md)",
        "TOUJOURS possible : vérifier un décodage à la main dans `cyberchef` (hors-ligne)",
    ],
    "données binaires inconnues": [
        "SI entropie haute (>7.5) = chiffré/compressé :  python toolkit/crypto/xor_attack.py {f}   (AES ? clé ailleurs ?)",
        "SI XOR soupçonné                             :  `xortool {f}` (longueur de clé) puis `xortool {f} -l L -c 20`",
        "TOUJOURS : `diec {f}` (format reconnu ?)",
        "SI entropie moyenne = format maison / VM     :  toolkit/reverse/vm_template.py",
        "TOUJOURS : xxd {f} | head   (en-tête)   ;   binwalk -e {f}   (fichiers imbriqués)",
    ],
}


def checklist(tags, path):
    printed = set()
    say("b", "  (pistes conditionnelles : n'applique que celles dont la condition est vraie)")
    for t in tags:
        for key, items in CHECKLISTS.items():
            if key in t and key not in printed:
                printed.add(key)
                say("b", f"  -- {key} --")
                for it in items:
                    print(f"   [ ] {it.replace('{f}', path)}")


RSA_HINT = re.compile(r"\b(n|N)\s*[:=]\s*(0x[0-9a-fA-F]{20,}|\d{20,})")
DH_HINT = re.compile(r"\b(p|g|A|B)\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)")


def analyse_text(data: bytes, path: str):
    text = data.decode("utf-8", errors="ignore")
    if RSA_HINT.search(text):
        say("y", "[!] paramètres RSA détectés -> lancement de rsa_attack.py")
        sub = subprocess.run([sys.executable, os.path.join(HERE, "crypto", "rsa_attack.py"), "-f", path],
                             capture_output=True, text=True)
        print(sub.stdout, end="")
        if "Rien trouvé" in sub.stdout:
            bits = max(int(v, 0).bit_length() for _, v in RSA_HINT.findall(text))
            if bits <= 400:
                say("y", f"[!] n fait {bits} bits : factorisable avec cado-nfs  ->  cado <n>   (quelques minutes)")
            else:
                say("y", f"[!] n fait {bits} bits : trop gros pour cado ; chercher une fuite "
                         "(bits de p, dp, d partiel) -> Coppersmith avec `sage`")
    elif len(DH_HINT.findall(text)) >= 3:
        say("y", "[!] ressemble à du Diffie-Hellman (p, g, A, B) -> toolkit/crypto/dlog.py (p-1 friable ?) ; sinon `sage`")
    if re.search(r"EllipticCurve|\bcurve\b|secp|y\^2|y\*\*2", text):
        say("y", "[!] courbe elliptique -> `sage` : E = EllipticCurve(GF(p), [a, b]); E.order() ; "
                 "ordre friable / courbe anomale / singulière ?")
    if re.search(r"\b(r|s1|s2|sig|signature)\b", text) and "ecdsa" in text.lower():
        say("y", "[!] ECDSA mentionné -> vérifier si deux signatures partagent le même r (toolkit/crypto/ecdsa_nonce.py)")
    for kw, hint in [("AES.MODE_ECB", "ECB -> byte-at-a-time / cut-and-paste (toolkit/crypto/aes_attacks.py)"),
                     ("AES.MODE_CBC", "CBC -> padding oracle ? bitflip ? IV réutilisé/contrôlable ?"),
                     ("AES.MODE_CTR", "CTR -> nonce réutilisé = XOR de keystream (toolkit/crypto/xor_attack.py --crib)"),
                     ("random.seed", "PRNG seedé (temps ?) -> reproduire la graine"),
                     ("getrandbits", "Mersenne Twister : 624 sorties de 32 bits -> état prédictible (randcrack)"),
                     ("md5(", "hash MD5 -> length extension ? collision ?"),
                     ("sha1(", "SHA1(secret+msg) -> length extension (toolkit/crypto/hash_ext.py)"),
                     ("sha256(", "SHA256(secret+msg) -> length extension (toolkit/crypto/hash_ext.py)")]:
        if kw in text:
            say("y", f"[!] {hint}")
    if len(data) < 20000:
        sub = subprocess.run([sys.executable, os.path.join(HERE, "crypto", "decode.py"), "-f", path, "--depth", "6"],
                             capture_output=True, text=True, timeout=60)
        if "[+]" in sub.stdout:
            say("g", "[decode] " + sub.stdout.strip())


def triage(path: str, deep: bool = False):
    data = open(path, "rb").read()
    say("g", f"\n======== {path}  ({len(data)} octets)")
    tags = identify(data, path)
    say("y", f"[type] {', '.join(tags)}")
    ent = entropy(data)
    say("y", f"[entropie] {ent:.2f} bits/octet" + ("  -> chiffré / compressé / packé" if ent > 7.5 else ""))

    found = set(find_flags(data))
    found |= set(find_flags(data[::-1]))
    found |= set(find_flags("".join(utf16_strings(data))))
    # stack strings : "CONGO" éclaté en mov byte -> on retire les opcodes entre les caractères (heuristique)
    compact = bytes(b for b in data if 0x20 <= b < 0x7f)
    found |= set(f for f in find_flags(compact) if len(f) < 80)
    if found:
        say("r", f"[FLAG?] {found}  (vérifie-le avant de soumettre : 10 essais max)")
    else:
        hints = [s for s in strings(data) if re.search(r"flag|congo|pass|key|secret|correct|wrong|bravo|win", s, re.I)]
        if hints:
            say("y", "[strings utiles] " + " | ".join(hints[:15]))
        b64 = [s for s in strings(data, 16) if re.fullmatch(r"[A-Za-z0-9+/]{16,}={0,2}", s)]
        if b64:
            say("y", "[base64 ?] " + " | ".join(b64[:5]))

    if any(t.startswith("texte") for t in tags):
        analyse_text(data, path)
    external_analysis(tags, path, deep)
    say("b", "[checklist]")
    checklist(tags, path)


def main():
    deep = "--deep" in sys.argv[1:]
    args = [a for a in sys.argv[1:] if a != "--deep"]
    if not args:
        print(__doc__)
        sys.exit(1)
    for arg in args:
        if os.path.isdir(arg):
            for root, _, files in os.walk(arg):
                for f in sorted(files):
                    if f != "ETAPES.md":  # journal des solutions : ne pas le re-trier
                        triage(os.path.join(root, f), deep)
        else:
            triage(arg, deep)


if __name__ == "__main__":
    main()
