# Prüfungssetup – Passwortwiederherstellung (W3WI_SE411)

Setup-Skripte, um auf dem von der DHBW gestellten Prüfungs-Mac schnell eine
funktionierende Umgebung für das bewertete Lab am 7. September aufzubauen
(hashcat, John the Ripper Jumbo, GNU-Tools, Basis-Wordlist).

**Enthält bewusst keine Lösungen zu den Übungsaufgaben** – nur generisches
Tooling-Setup, das für jeden Kursteilnehmer nützlich ist.

## Warnung

Skripte nicht auf dienstlichen Geräten ausführen!

## Verwendung am Prüfungstag

```bash
curl -fsSL https://raw.githubusercontent.com/fabibabi5/dhbwpracitsec/v1-exam/setup.sh | bash
```

Danach neues Terminal öffnen (oder `source ~/.zprofile`) und testen:

```bash
curl -fsSL https://raw.githubusercontent.com/fabibabi5/dhbwpracitsec/v1-exam/verify.sh | bash
```

Voraussetzung: Internetzugang und `curl` sind auf dem Prüfungsrechner erlaubt und funktionsfähig.

## Struktur

| Datei | Zweck |
|---|---|
| `setup.sh` | Installiert Xcode CLT, Homebrew, hashcat, john-jumbo, GNU-grep/sed, lädt rockyou.txt |
| `verify.sh` | Prüft nach dem Setup, ob alles korrekt funktioniert (inkl. Mini-Hashcat-Testlauf) |