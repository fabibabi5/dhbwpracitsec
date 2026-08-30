#!/usr/bin/env bash
#
# setup.sh — Prüfungssetup Passwortwiederherstellung (W3WI_SE411, DHBW)
#
# Zweck: Installiert auf einem frischen macOS-Rechner alles, was die
# Kursunterlagen (02-passwortsicherheit.md, 03-passwortwiederherstellung.md)
# voraussetzen: hashcat, John the Ripper (Jumbo, inkl. *2john-Skripte),
# GNU-Versionen von grep/sed (weil die Folien GNU-Syntax wie `grep -Po`
# verwenden, die macOS' BSD-grep nicht kennt), sowie eine Basis-Wordlist.
#
# Nutzung am Prüfungstag:
#   curl -fsSL https://raw.githubusercontent.com/<user>/<repo>/<tag>/setup.sh | bash
#
# WICHTIG: Vorher auf einem NICHT-dienstlichen Mac einmal komplett
# durchtesten! Vorher beim Dozenten klären, ob Internetzugang während
# der Setup-Phase erlaubt ist.

set -euo pipefail

log() { printf '\n\033[1;34m==>\033[0m %s\n' "$1"; }
warn() { printf '\n\033[1;33m!!\033[0m %s\n' "$1"; }

# ---------------------------------------------------------------------------
log "1/6 Xcode Command Line Tools prüfen"
# ---------------------------------------------------------------------------
if ! xcode-select -p >/dev/null 2>&1; then
  warn "Command Line Tools fehlen. Installation wird angestoßen (GUI-Popup)."
  xcode-select --install
  echo "Bitte im Popup bestätigen, danach dieses Skript erneut ausführen."
  exit 1
else
  echo "OK: $(xcode-select -p)"
fi

# ---------------------------------------------------------------------------
log "2/6 Homebrew prüfen / installieren"
# ---------------------------------------------------------------------------
if ! command -v brew >/dev/null 2>&1; then
  /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
fi

if [ -x /opt/homebrew/bin/brew ]; then
  eval "$(/opt/homebrew/bin/brew shellenv)"   # Apple Silicon
elif [ -x /usr/local/bin/brew ]; then
  eval "$(/usr/local/bin/brew shellenv)"      # Intel
else
  warn "brew wurde installiert, aber der Pfad wurde nicht gefunden. Terminal neu starten und Skript erneut ausführen."
  exit 1
fi
echo "OK: $(brew --version | head -1)"

# ---------------------------------------------------------------------------
log "3/6 Kern-Tools installieren (hashcat, john-jumbo, GNU-Tools, p7zip)"
# ---------------------------------------------------------------------------
# john-jumbo statt john: nur die Jumbo-Version bringt die *2john-Skripte mit
# (pdf2john, dmg2john, 7z2john, keepass2john, iwork2john, libreoffice2john, ...)
brew install hashcat john-jumbo gnu-sed grep coreutils wget p7zip

# ---------------------------------------------------------------------------
log "4/6 GNU-Tools und *2john-Skripte im PATH verfügbar machen"
# ---------------------------------------------------------------------------
SHELL_RC="$HOME/.zprofile"
touch "$SHELL_RC"

JOHN_SHARE="$(brew --prefix john-jumbo)/share/john"
GNUBIN="$(brew --prefix coreutils)/libexec/gnubin"

add_once() {
  # Fügt eine Zeile nur hinzu, falls sie noch nicht in der Datei steht
  grep -qxF "$1" "$SHELL_RC" 2>/dev/null || echo "$1" >> "$SHELL_RC"
}

add_once "export PATH=\"$GNUBIN:\$PATH\""
add_once "export PATH=\"$JOHN_SHARE:\$PATH\""
add_once "alias grep=ggrep"
add_once "alias sed=gsed"

# Für die aktuelle Skript-Ausführung direkt aktivieren (gilt nicht rückwirkend
# fürs Terminal-Fenster - danach `source ~/.zprofile` oder neues Fenster!)
export PATH="$GNUBIN:$JOHN_SHARE:$PATH"

echo "*2john-Skripte gefunden unter: $JOHN_SHARE"
ls "$JOHN_SHARE" | grep 2john || warn "Keine *2john-Skripte gefunden - Installation prüfen!"

# ---------------------------------------------------------------------------
log "5/6 Wordlist laden (rockyou.txt via SecLists)"
# ---------------------------------------------------------------------------
mkdir -p "$HOME/wordlists"
cd "$HOME/wordlists"
if [ ! -f rockyou.txt ]; then
  curl -fsSL -o rockyou.txt.tar.gz \
    https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Leaked-Databases/rockyou.txt.tar.gz
  tar -xzf rockyou.txt.tar.gz
  rm -f rockyou.txt.tar.gz
fi
echo "Wordlist bereit: $HOME/wordlists/rockyou.txt ($(wc -l < rockyou.txt) Zeilen)"

# ---------------------------------------------------------------------------
log "6/6 Fertig"
# ---------------------------------------------------------------------------
cat <<'EOF'

Nächste Schritte:
  1. Neues Terminal öffnen ODER `source ~/.zprofile` ausführen.
  2. verify.sh aus diesem Repo laufen lassen, um alles zu testen.
  3. Bei Problemen: `brew doctor` und `brew install --verbose <paket>`.

EOF