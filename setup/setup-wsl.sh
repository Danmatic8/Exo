#!/usr/bin/env bash
# Installation de l'environnement CongoCTF (Ubuntu/WSL ou Kali).  Durée : 20-40 min.
#   bash setup/setup-wsl.sh
# Idempotent : relançable sans risque. Tout ce qui est Python va dans ~/ctf-venv.
set -u
TOOLS="$HOME/tools"; VENV="$HOME/ctf-venv"
mkdir -p "$TOOLS"
ok()   { printf '\033[92m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[93m[!]\033[0m %s\n' "$*"; }

# ---------------------------------------------------------------- paquets système
PKGS="build-essential gdb gdb-multiarch ltrace strace binutils file xxd hexedit bsdmainutils
  upx-ucl binwalk radare2 python3-venv python3-dev libgmp-dev libmpfr-dev libmpc-dev
  openjdk-17-jdk unzip git curl wget cmake netcat-openbsd socat john hashcat"
sudo apt-get update -qq
# apt annule TOUTE l'installation si un seul paquet n'existe pas dans le dépôt :
# on ne garde que les paquets disponibles, et on signale les autres.
AVAIL=""; MISSING=""
for p in $PKGS; do
  if apt-cache policy "$p" 2>/dev/null | grep -q "Candidate: [^(]"; then AVAIL="$AVAIL $p"; else MISSING="$MISSING $p"; fi
done
[ -n "$MISSING" ] && warn "absents des dépôts apt (installés autrement plus bas si possible) :$MISSING"
sudo apt-get install -y -qq $AVAIL || warn "apt-get install a échoué"
# vérification réelle des outils indispensables
for b in gcc gdb ltrace strace upx unzip cmake git curl java; do
  command -v "$b" >/dev/null || warn "outil manquant après apt : $b"
done
command -v gcc >/dev/null && command -v unzip >/dev/null && ok "paquets système"

# ---------------------------------------------------------------- Python
if [ ! -x "$VENV/bin/pip" ]; then
  python3 -m venv "$VENV" 2>/dev/null || { python3 -m venv --without-pip "$VENV" && curl -sS https://bootstrap.pypa.io/get-pip.py | "$VENV/bin/python"; }
fi
"$VENV/bin/pip" install -q --upgrade pip
"$VENV/bin/pip" install -q pycryptodome gmpy2 sympy z3-solver ecdsa pwntools pytest \
  unicorn capstone keystone-engine frida-tools uncompyle6 decompyle3 randcrack requests tqdm
ok "venv Python : source $VENV/bin/activate"
# angr dans un venv séparé (très lourd, conflits de dépendances fréquents)
[ -x "$HOME/angr-venv/bin/python" ] || { python3 -m venv "$HOME/angr-venv" && "$HOME/angr-venv/bin/pip" install -q angr; } \
  && ok "angr : ~/angr-venv/bin/python" || warn "angr non installé"

# ---------------------------------------------------------------- pwndbg (gdb)
if [ ! -d "$TOOLS/pwndbg" ]; then
  git clone -q https://github.com/pwndbg/pwndbg "$TOOLS/pwndbg" && (cd "$TOOLS/pwndbg" && ./setup.sh >/dev/null 2>&1) \
    && ok "pwndbg" || warn "pwndbg : installer à la main (voir README pwndbg)"
fi

# ---------------------------------------------------------------- Ghidra
if [ ! -d "$TOOLS/ghidra" ]; then
  URL=$(curl -s https://api.github.com/repos/NationalSecurityAgency/ghidra/releases/latest | grep -o 'https://[^"]*ghidra_[^"]*\.zip' | head -1)
  if [ -n "$URL" ]; then
    wget -q "$URL" -O /tmp/ghidra.zip && unzip -q /tmp/ghidra.zip -d "$TOOLS" && mv "$TOOLS"/ghidra_* "$TOOLS/ghidra" && ok "Ghidra : $TOOLS/ghidra/ghidraRun"
  else warn "Ghidra : télécharger depuis https://github.com/NationalSecurityAgency/ghidra/releases"; fi
fi
# Astuce : sous Windows, installer aussi Ghidra côté Windows (Java 17+) : l'interface est plus fluide qu'en WSLg.

# ---------------------------------------------------------------- jadx
if [ ! -d "$TOOLS/jadx" ]; then
  URL=$(curl -s https://api.github.com/repos/skylot/jadx/releases/latest | grep -o 'https://[^"]*jadx-[0-9.]*\.zip' | head -1)
  [ -n "$URL" ] && wget -q "$URL" -O /tmp/jadx.zip && unzip -q /tmp/jadx.zip -d "$TOOLS/jadx" && ok "jadx : $TOOLS/jadx/bin/jadx-gui"
fi

# ---------------------------------------------------------------- pycdc (décompilateur .pyc 3.9+)
if [ ! -x "$TOOLS/pycdc/pycdc" ]; then
  { [ -d "$TOOLS/pycdc" ] || git clone -q https://github.com/zrax/pycdc "$TOOLS/pycdc"; } && (cd "$TOOLS/pycdc" && cmake . >/dev/null && make -j"$(nproc)" >/dev/null) \
    && ok "pycdc : $TOOLS/pycdc/pycdc" || warn "pycdc : échec de compilation"
fi

# ---------------------------------------------------------------- RsaCtfTool, pyinstxtractor, GoReSym, hash_extender
[ -d "$TOOLS/RsaCtfTool" ] || { git clone -q https://github.com/RsaCtfTool/RsaCtfTool "$TOOLS/RsaCtfTool" && "$VENV/bin/pip" install -q -r "$TOOLS/RsaCtfTool/requirements.txt" && ok "RsaCtfTool"; } || warn "RsaCtfTool"
[ -f "$TOOLS/pyinstxtractor.py" ] || wget -q https://raw.githubusercontent.com/extremecoders-re/pyinstxtractor/master/pyinstxtractor.py -O "$TOOLS/pyinstxtractor.py"
if [ ! -x "$TOOLS/GoReSym" ]; then
  URL=$(curl -s https://api.github.com/repos/mandiant/GoReSym/releases/latest | grep -o 'https://[^"]*GoReSym[^"]*\.zip' | head -1)
  [ -n "$URL" ] && wget -q "$URL" -O /tmp/goresym.zip && unzip -qo /tmp/goresym.zip -d "$TOOLS/goresym" && \
    ln -sf "$(find "$TOOLS/goresym" -name 'GoReSym_lin' -o -name 'GoReSym' -type f | head -1)" "$TOOLS/GoReSym" && chmod +x "$TOOLS/GoReSym" && ok "GoReSym"
fi
# radare2 (optionnel : Ghidra suffit). Absent des dépôts récents d'Ubuntu -> compilation depuis les sources.
if ! command -v r2 >/dev/null; then
  { [ -d "$TOOLS/radare2" ] || git clone -q --depth 1 https://github.com/radareorg/radare2 "$TOOLS/radare2"; } \
    && (cd "$TOOLS/radare2" && sys/install.sh >/dev/null 2>&1) && ok "radare2" \
    || warn "radare2 non installé (optionnel, Ghidra suffit)"
fi

# ---------------------------------------------------------------- SageMath (optionnel mais conseillé par le guide)
# Le plus simple et le plus fiable : Docker (Docker Desktop est déjà installé côté Windows)
#   docker pull sagemath/sagemath
#   alias sage='docker run -it --rm -v "$PWD":/home/sage/work -w /home/sage/work sagemath/sagemath sage'
# ou conda : mamba create -n sage sage python=3.11

# ---------------------------------------------------------------- alias
grep -q "# congoctf" ~/.bashrc || cat >> ~/.bashrc <<EOF
# congoctf
export CTF="/mnt/c/Users/$USER/Desktop/CTF-Training"
[ -d "\$CTF" ] || export CTF="\$(ls -d /mnt/c/Users/*/Desktop/CTF-Training 2>/dev/null | head -1)"
alias ctf='source $VENV/bin/activate && cd "\$CTF"'
alias triage='$VENV/bin/python "\$CTF/toolkit/triage.py"'
alias rsa='$VENV/bin/python "\$CTF/toolkit/crypto/rsa_attack.py"'
alias xorx='$VENV/bin/python "\$CTF/toolkit/crypto/xor_attack.py"'
alias magic='$VENV/bin/python "\$CTF/toolkit/crypto/decode.py"'
alias classical='$VENV/bin/python "\$CTF/toolkit/crypto/classical.py"'
alias hashext='$VENV/bin/python "\$CTF/toolkit/crypto/hash_ext.py"'
alias dlog='$VENV/bin/python "\$CTF/toolkit/crypto/dlog.py"'
alias patchbin='$VENV/bin/python "\$CTF/toolkit/reverse/patch.py"'
alias ghidra='$TOOLS/ghidra/ghidraRun'
alias jadx='$TOOLS/jadx/bin/jadx-gui'
alias pycdc='$TOOLS/pycdc/pycdc'
alias sage='docker run -it --rm -v "\$PWD":/home/sage/work -w /home/sage/work sagemath/sagemath sage'
EOF
ok "alias ajoutés à ~/.bashrc  (ouvre un nouveau terminal puis tape : ctf)"
