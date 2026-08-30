#!/usr/bin/env bash
#
# verify.sh — Prüft, ob setup.sh erfolgreich war.
# Direkt nach setup.sh ausführen (neues Terminal oder `source ~/.zprofile` vorher!).

ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$1"; }
fail() { printf '  \033[1;31m✗\033[0m %s\n' "$1"; }

echo "== Tools =="
if command -v hashcat >/dev/null 2>&1; then
  ok "hashcat: $(hashcat --version)"
else
  fail "hashcat fehlt"
fi

if command -v john >/dev/null 2>&1; then
  ok "john: $(john --version 2>&1 | head -1)"
else
  fail "john fehlt"
fi

echo
echo "== GNU-Tools (statt BSD-Varianten) =="
if echo "abc123def" | ggrep -Po '\d+' | grep -q 123; then
  ok "ggrep -P funktioniert (Perl-Regex/Lookahead wie in den Folien)"
else
  fail "ggrep -P funktioniert NICHT - PATH/Installation prüfen"
fi

if echo "a:b:c" | gsed -E 's/^[^:]+://' | grep -q '^b:c$'; then
  ok "gsed -E funktioniert (wie in 03-passwortwiederherstellung.md verwendet)"
else
  fail "gsed -E funktioniert NICHT"
fi

echo
echo "== *2john-Skripte =="
JOHN_SHARE="$(brew --prefix john-jumbo 2>/dev/null)/share/john"
for script in pdf2john.pl dmg2john 7z2john.pl keepass2john iwork2john.py libreoffice2john.py; do
  if [ -f "$JOHN_SHARE/$script" ]; then
    ok "$script vorhanden"
  else
    fail "$script NICHT gefunden unter $JOHN_SHARE"
  fi
done

echo
echo "== Wordlist =="
if [ -f "$HOME/wordlists/rockyou.txt" ]; then
  ok "rockyou.txt: $(wc -l < "$HOME/wordlists/rockyou.txt") Zeilen"
else
  fail "rockyou.txt fehlt unter ~/wordlists/"
fi

echo
echo "== Mini-Funktionstest: MD5 einer bekannten PIN knacken (Aufgabe 4.1-Stil) =="
TMP_HASH=$(mktemp)
# md5("1234") zur Selbstprüfung des Toolchains, nicht die Original-Übungsaufgabe
echo -n "81dc9bdb52d04dc20036dbd8313ed055" > "$TMP_HASH"
if hashcat -m 0 -a 3 "$TMP_HASH" '?d?d?d?d' --potfile-disable -O 2>/dev/null | grep -qi '1234'; then
  ok "hashcat Maskenangriff funktioniert End-to-End"
else
  fail "hashcat-Testlauf ohne Treffer - ggf. GPU-Backend/OpenCL prüfen (hashcat -I)"
fi
rm -f "$TMP_HASH"