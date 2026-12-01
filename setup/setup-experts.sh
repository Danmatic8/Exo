#!/usr/bin/env bash
# Outils experts complémentaires (après setup-wsl.sh). Sans sudo. Idempotent : relançable sans risque.
#   bash setup/setup-experts.sh            # outils légers (~400 Mo)
#   bash setup/setup-experts.sh --sage     # + SageMath via Docker (~5 Go, Docker Desktop doit tourner)
#   bash setup/setup-experts.sh --cado     # + cado-nfs (factorisation RSA 200-400 bits, compilation ~30 min)
#
# Linux (~/tools)   : FLOSS, apktool, cado-nfs     |  venv : xortool owiener lief pefile dnfile ropper
# Windows (C:\Users\<toi>\ctf-tools) : CyberChef (hors-ligne), Detect It Easy, capa, dnSpyEx
set -u
TOOLS="$HOME/tools"; VENV="$HOME/ctf-venv"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WINHOME="$(echo "$ROOT" | sed -n 's#^\(/mnt/[a-z]/Users/[^/]*\)/.*#\1#p')"
WINTOOLS="${WINHOME:-$HOME}/ctf-tools"
mkdir -p "$TOOLS" "$WINTOOLS"
ok()   { printf '\033[92m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[93m[!]\033[0m %s\n' "$*"; }
SAGE=0; CADO=0
for a in "$@"; do case "$a" in --sage) SAGE=1 ;; --cado) CADO=1 ;; esac; done

# ---------------------------------------------------------------- garde-fou espace disque
# Le disque d'Ubuntu (ext4.vhdx) vit sur C: : si C: est plein, WSL peut se corrompre.
need=3; [ $SAGE = 1 ] && need=$((need + 7)); [ $CADO = 1 ] && need=$((need + 1))
free_c=$(df --output=avail -BG /mnt/c 2>/dev/null | tail -1 | tr -dc 0-9)
if [ -n "$free_c" ] && [ "$free_c" -lt "$need" ]; then
  warn "seulement ${free_c} Go libres sur C: (il en faut au moins ${need}). Libère de la place puis relance."
  exit 1
fi

# dernière release GitHub : URL du premier fichier dont le nom correspond à la regex
gh_asset() {
  curl -s "https://api.github.com/repos/$1/releases/latest" \
    | grep -oE '"browser_download_url": *"[^"]*"' | cut -d'"' -f4 | grep -E "$2" | head -1
}
# fetch <repo> <regex> <dossier>  : télécharge + dézippe dans <dossier> (si absent)
fetch() {
  [ -d "$3" ] && { ok "$(basename "$3") déjà installé"; return 0; }
  local url; url=$(gh_asset "$1" "$2")
  [ -z "$url" ] && { warn "$1 : fichier introuvable dans la dernière release"; return 1; }
  local tmp; tmp=$(mktemp --suffix=.zip)
  wget -q "$url" -O "$tmp" && mkdir -p "$3" && unzip -qo "$tmp" -d "$3" && rm -f "$tmp" \
    && ok "$(basename "$3") : $3" || { rm -rf "$tmp" "$3"; warn "$1 : échec du téléchargement"; return 1; }
}

# ---------------------------------------------------------------- Python (venv ctf)
"$VENV/bin/pip" install -q xortool owiener lief pefile dnfile ropper \
  && ok "pip : xortool owiener lief pefile dnfile ropper" || warn "pip : certains paquets ont échoué"

# ---------------------------------------------------------------- reverse (Linux)
fetch mandiant/flare-floss 'floss-v[0-9.]+-linux\.zip$' "$TOOLS/floss" && chmod +x "$TOOLS/floss/floss" 2>/dev/null
# capa Linux exige glibc >= 2.38 (Ubuntu 22.04 = 2.35) : on prend la version Windows, appelable depuis WSL.
[ -x "$TOOLS/capa/capa" ] && ! "$TOOLS/capa/capa" --version >/dev/null 2>&1 && rm -rf "$TOOLS/capa"
fetch mandiant/capa 'capa-v[0-9.]+-windows\.zip$' "$WINTOOLS/capa"
if [ ! -f "$TOOLS/apktool/apktool.jar" ]; then
  url=$(gh_asset iBotPeaches/Apktool 'apktool_[0-9.]+\.jar$')
  mkdir -p "$TOOLS/apktool" && [ -n "$url" ] && wget -q "$url" -O "$TOOLS/apktool/apktool.jar" \
    && ok "apktool : $TOOLS/apktool/apktool.jar" || warn "apktool : échec"
fi

# ---------------------------------------------------------------- Windows (natifs, plus fluides)
fetch gchq/CyberChef 'CyberChef_[^/]*\.zip$' "$WINTOOLS/CyberChef"
fetch horsicq/DIE-engine 'die_win64_[0-9.]+\.zip$' "$WINTOOLS/die"
fetch dnSpyEx/dnSpy 'dnSpy-net-win64\.zip$' "$WINTOOLS/dnSpy"

# ---------------------------------------------------------------- SageMath (Docker)
if [ $SAGE = 1 ]; then
  if timeout 15 docker info >/dev/null 2>&1; then
    docker pull sagemath/sagemath:latest && ok "SageMath : tape  sage" || warn "docker pull sagemath a échoué"
  else warn "Docker Desktop n'est pas lancé : démarre-le puis relance avec --sage"; fi
fi

# ---------------------------------------------------------------- cado-nfs (factorisation)
# cado-nfs exige les modules Python sqlite3 + flask + requests : on compile avec le Python du venv.
if [ $CADO = 1 ] && [ ! -e "$TOOLS/cado-nfs/build/$(hostname)/cado-nfs.py" ]; then
  "$VENV/bin/pip" install -q flask requests
  { [ -d "$TOOLS/cado-nfs" ] || git clone -q --depth 1 https://gitlab.inria.fr/cado-nfs/cado-nfs.git "$TOOLS/cado-nfs"; } \
    && (cd "$TOOLS/cado-nfs" && rm -rf build && export PATH="$VENV/bin:$PATH" PYTHON="$VENV/bin/python" \
        && make -j2 >/tmp/cado-build.log 2>&1) \
    && ok "cado-nfs : cado N   (ex : cado 90377629292003121684002147101760858109247336549001090677693)" \
    || warn "cado-nfs : échec de compilation (voir /tmp/cado-build.log)"
fi

# ---------------------------------------------------------------- alias
W="$(echo "$WINTOOLS" | sed 's#^/mnt/\([a-z]\)/#\U\1:/#')"
grep -q "# congoctf-experts" ~/.bashrc || cat >> ~/.bashrc <<EOF
# congoctf-experts
alias floss='$TOOLS/floss/floss'
alias capa='"$WINTOOLS/capa/capa.exe"'
alias apktool='java -jar $TOOLS/apktool/apktool.jar'
alias diec='"$WINTOOLS/die/diec.exe"'
alias die='"$WINTOOLS/die/die.exe" &'
alias dnspy='"$WINTOOLS/dnSpy/dnSpy.exe" &'
alias cyberchef='explorer.exe "\$(wslpath -w "\$(ls $WINTOOLS/CyberChef/CyberChef*.html | head -1)")"'
alias cado='$VENV/bin/python $TOOLS/cado-nfs/cado-nfs.py'
EOF
# sage : fonction (pas un alias). Lancer un .sage directement depuis /mnt/c échoue (chmod interdit sur
# un dossier Windows monté dans Docker) : on copie le dossier du script dans le conteneur avant de l'exécuter.
grep -q "# congoctf-sage" ~/.bashrc || cat >> ~/.bashrc <<'EOF'
# congoctf-sage
unalias sage 2>/dev/null
sage() {
  local tty=-i; [ -t 0 ] && tty=-it
  if [ $# -ge 1 ] && [ -f "$1" ]; then
    local dir f; dir="$(cd "$(dirname "$1")" && pwd)"; f="$(basename "$1")"; shift
    docker run --rm $tty -v "$dir":/w:ro --entrypoint bash sagemath/sagemath \
      -c 'mkdir -p /tmp/w && cp -r /w/. /tmp/w/ && cd /tmp/w && exec sage "$@"' _ "$f" "$@"
  else
    docker run --rm $tty -v "$PWD":/w -w /w --entrypoint sage sagemath/sagemath "$@"
  fi
}
EOF
ok "alias ajoutés (nouveau terminal) : floss capa apktool diec die dnspy cyberchef cado xortool sage"
echo "    CyberChef hors-ligne : ouvre ${W}/CyberChef/CyberChef_*.html dans ton navigateur Windows"
