# Passwortwiederherstellung – Cheatsheet (Hashcat & John the Ripper)

> Referenzmaterial zum Modul **W3WI_SE411 – Forschungsseminar Informatik / Advanced Practical IT Security** (DHBW Mannheim, Prof. Dr. Michael Eichberg), 1. Semester: *Passwortsicherheit & Passwortwiederherstellung*.
> Basiert auf den Folien „Passwortsicherheit" (v2.2.3.1) und „Passwortwiederherstellung" (v2.1.0.1) sowie den zugehörigen Übungsaufgaben.
>
> ⚠️ Nur im Rahmen des autorisierten Lab-/Prüfungskontexts anzuwenden. Unbefugter Zugriff auf fremde Daten ist nach § 202a StGB strafbar.

---

## 1. Setup auf macOS

Die Prüfung findet auf einem Mac statt; einige Linux-Gewohnheiten müssen angepasst werden.

```bash
brew install hashcat
brew install john-jumbo        # Jumbo-Build: enthält die *2john-Skripte (pdf2john, keepass2john, 7z2john, iwork2john, ...)
brew install p7zip             # 7z-CLI, falls Archive selbst geöffnet werden müssen
brew install grep gnu-sed gawk # -> ggrep, gsed, gawk
```

**Wichtig:** macOS liefert standardmäßig **BSD-grep/-sed** aus. Diese unterstützen kein `-P` (Perl-kompatible Regex), das in den Folienbeispielen verwendet wird (`grep -Po "..."`). Auf dem Prüfungsrechner daher konsequent:

```bash
ggrep -Po "..."   statt   grep -Po "..."
gsed -E "..."     statt   sed -E "..."   # BSD-sed -E existiert zwar, aber Ersetzungssyntax weicht ab
```

Die `*2john`-Skripte liegen nach der Installation z. B. unter:
```bash
$(brew --prefix john-jumbo)/share/john/   # pdf2john.pl, keepass2john, 7z2john.pl, iwork2john.py, ...
```
Direkt aufrufbar sind i. d. R. `keepass2john`, `zip2john`, `ssh2john`; Perl-/Python-Skripte wie `pdf2john.pl`, `7z2john.pl`, `iwork2john.py` ggf. mit vollem Pfad oder `perl`/`python3` davor aufrufen, falls sie nicht direkt im `$PATH` liegen.

`openssl` ist auf macOS vorinstalliert (LibreSSL-Fork von Apple). Für exakte Kompatibilität mit dem `-md`-Flag und aktuellen Cipher-Optionen ggf. `brew install openssl` und den Homebrew-Pfad vorziehen.

---

## 2. Wortlisten

Referenzpfade unter Kali Linux (falls nicht lokal vorhanden, vorher besorgen/mitbringen):

```
/usr/share/wordlists/rockyou.txt
/usr/share/dict/wordlist-probable.txt
/usr/share/dict/cracklib-small
/usr/share/wordlists/metasploit/*.txt
```

---

## 3. Angriffsmodi (`-a`)

| Modus | Name | Beschreibung |
|---|---|---|
| `-a0` | Wörterbuch | Kandidaten aus einer (mit `-r` optional gemangelten) Wortliste |
| `-a1` | Kombination | Kreuzprodukt zweier Wörterbücher (`dict1 × dict2`) |
| `-a3` | Brute-Force / Maske | Alle Kombinationen eines definierten Zeichensatzes |
| `-a6` | Hybrid (Wörterbuch + Maske) | `dict` + angehängte Maske, z. B. Wort + 4 Ziffern |
| `-a7` | Hybrid (Maske + Wörterbuch) | Maske + angehängtes Wort |

## 4. Zeichensätze (Maskenangriff)

| Platzhalter | Zeichensatz |
|---|---|
| `?l` | `a-z` |
| `?u` | `A-Z` |
| `?d` | `0-9` |
| `?s` | Sonderzeichen (`` !"$%&'()*+,-./:;<=>?@[]^_{|}~` ``) |
| `?a` | `?l?u?d?s` |
| `-1`…`-4` | bis zu 4 eigene Zeichensätze, z. B. `-1 '$€!'` → referenzierbar als `?1` |

## 5. Relevante Hashcat-Modi (`-m`) & Extraktionswerkzeuge

| Dateityp / Quelle | Extraktion | Hashcat `-m` | Bemerkung |
|---|---|---|---|
| Linux-Login (`/etc/shadow`) SHA512crypt (`$6$`) | – | `1800` | Standard 5000 Runden |
| Linux-Login SHA256crypt (`$5$`, veraltet) | – | `7400` | |
| Linux-Login yescrypt (`$y$`/`$7$`, aktueller Standard) | – | von Hashcat nicht nativ unterstützt | John (jumbo) unterstützt yescrypt teilweise – ggf. dort testen, oder `hashcat --identify` prüfen |
| PDF (Acrobat, div. Versionen) | `pdf2john.pl datei.pdf > hash.txt` | `10400`–`10420` (RC4-Varianten) / `10500` (1.4–1.6) / `10600` (1.7 Level 3) / `10700` (1.7 Level 8, AES-256) | Version steht im `pdf2john`-Output; bei Unsicherheit `hashcat --identify hash.txt` |
| 7-Zip (`.7z`) | `7z2john.pl datei.7z > hash.txt` | `11600` | Bei LZMA/LZMA2-komprimiertem Inhalt kann das Cracking spürbar langsamer sein |
| KeePass (`.kdbx`) | `keepass2john datei.kdbx > hash.txt` | `13400` (KeePass 1 AES/Twofish & KeePass 2 AES, inkl. Argon2 in aktuellen Hashcat-Versionen) / `29700` (Keyfile-only-Variante) | Führenden Dateinamen vor dem `:` im Hash entfernen |
| Apple iWork (`.pages` / `.numbers` / `.key`) | `iwork2john.py datei.pages > hash.txt` | `23300` | PBKDF2-HMAC-SHA1 + AES-128; gilt gleichermaßen für Pages, Numbers und Keynote |
| LibreOffice (`.odt`/`.ods`) | `libreoffice2john.py datei.odt` | `18400` (ODF 1.2) / `18600` (ODF 1.1) | Prefix/Suffix vor Hashcat entfernen (`sed -E -e 's/[^:]+://' -e 's/:::::[^:]+$//'`) |
| Mac Disk Image (`.dmg`) | `dmg2john.py Container.dmg > Container.dmg.john` | – | **Nur John**, kein Hashcat-Support: `john --wordlist=... Container.dmg.john` |
| ZIP | `zip2john datei.zip > hash.txt` | `13600` (WinZip AES) / `17200`–`17225` (klassisches ZIP) | Je nach Verschlüsselungsart |
| „Java Hashcodes" (Java `Object.hashCode()`) | Wert direkt aus der Quelle übernehmen | `18700` | Kein kryptografischer Hash, sondern ein triviales 32-Bit-Verfahren – extrem kollisionsanfällig, i. d. R. sehr schnell brute-forcebar |
| Generische Verschlüsselung, z. B. `openssl enc -aes-256-cbc` | – | **kein Hashcat-Modus** (kein Hash, sondern direkte Verschlüsselung) | Siehe Abschnitt 7: Kandidaten direkt mit `openssl enc -d` durchprobieren |

Bei Unsicherheit über den korrekten Modus: `hashcat --identify hash.txt` (Hashcat ≥ 6.x) liefert Vorschläge anhand der Hash-Struktur.

## 6. Regeln & Kombinationstechniken

| Technik | Zweck | Beispiel |
|---|---|---|
| `-r best64.rule` | Allgemein bester Regelsatz (aus Wettbewerb) | `hashcat -m0 hash.md5 -a0 rockyou.txt -r best64.rule` |
| Eigene Regel `cd` | Groß-/Kleinschreibung anpassen, dann duplizieren | z. B. `Haus` → `HausHaus` |
| Eigene Regel `dc` | Erst duplizieren, dann anpassen | |
| Eigene Regel `d` | Einfach duplizieren | `Affe` → `AffeAffe` |
| `-a1 dict1 dict2` | Kreuzprodukt zweier Wörterbücher | Städte-Kombinationen: `Berlin` + `Hamburg` → `BerlinHamburg` |
| `-a6`/`-a7` | Hybrid Wörterbuch+Maske | Wort + Jahr/Sonderzeichen-Suffix |
| `hashcat --stdout dict1 dict2 -j '...'` | Wörterbuch-Kombination ohne Zwischenspeicherung, optional mit Trennzeichen | Kaskadierbar für 3+ Wörterbücher (siehe Folien, Szenario 10) |
| `princeprocessor` | Sehr schnelle Kombinatorik aus Fragmenten, direkt an Hashcat durchreichbar | `princeprocessor --pw-min=6 --pw-max=16 base.txt \| hashcat -m ... -r ...` |

## 7. Direkte Entschlüsselungsprüfung (kein Hash, sondern Verschlüsselung)

Manche Aufgaben liefern keinen Hash, sondern eine verschlüsselte Datei plus eine Liste möglicher Passwortkandidaten. Dann ist kein Hashcat-Lauf nötig, sondern ein direkter Entschlüsselungsversuch pro Kandidat:

```bash
while IFS= read -r cand; do
  if openssl enc -d -aes-256-cbc -md sha1 \
       -in datei.aes256cbc_sha1.encrypted \
       -pass "pass:${cand}" \
       -out /tmp/kandidat_test.out 2>/dev/null; then
    echo "Erfolgreich entschlüsselt mit: ${cand}"
    file /tmp/kandidat_test.out   # Plausibilität prüfen: sieht das Ergebnis wie echter Klartext aus?
  fi
done < password_candidates.txt
```

Hinweise:
- `openssl enc` bricht bei falschem Passwort meist mit `bad decrypt`/Padding-Fehler ab (Rückgabewert ≠ 0) – das reicht i. d. R. als Ausschlusskriterium.
- In seltenen Fällen kann ein falsches Passwort trotzdem ein (unsinniges) Padding erzeugen und „erfolgreich" aussehen → Ergebnis-Datei immer inhaltlich/mit `file` prüfen, nicht nur den Exit-Code.
- Der Dateiname `*.aes256cbc_sha1.*` ist bereits ein Indiz auf das verwendete Werkzeug: Diese selbstdokumentierende Namenskonvention (Cipher + KDF-Digest im Dateinamen) ist typisch für den direkten Aufruf von `openssl enc -aes-256-cbc -md sha1 ...` auf der Kommandozeile – GUI-Verschlüsselungstools benennen Dateien i. d. R. nicht auf diese Weise.
- `openssl enc` mit `-md sha1` nutzt intern `EVP_BytesToKey` (Salt + Passwort iterativ gehasht) zur Schlüssel-/IV-Ableitung; die Datei beginnt bei Verwendung von Salting mit der Kennung `Salted__` gefolgt vom 8-Byte-Salt.

## 8. Methodik / Vorgehen (prüfungsrelevant)

Die Bewertung folgt laut Übungsaufgaben-PDF diesem Schema – für **jede** Teilaufgabe zu dokumentieren und mündlich zu begründen:

**Vorbereitungsschritte**
1. Schritte zur Extraktion des Hashes (welches Tool, warum)
2. Schritte zur Aufbereitung des Hashes (Format für Hashcat/John passend machen)
3. Verwendete Quellen für (externe) Wörterbücher
4. Schritte zur Erstellung des Angriffs-Wörterbuchs
5. Schritte zur Bereitstellung des benötigten Tooling

**Eigentlicher Angriff**
6. Durchgeführte Schritte des Angriffs auf den/die Hash(es)
7. Das/die wiederhergestellte(n) Passwort(e)
8. Dauer der Suche (grobe Angabe in Minuten reicht)

**Wichtig:** Der Weg zählt, nicht nur das Ergebnis – ein sinnvoll begründeter, aber erfolgloser Ansatz kann das Ziel im Sinne des Labs dennoch erreichen. Für jede Teilaufgabe muss man in der Lage sein, Vorgehen und Alternativen im Prüfungsgespräch (~8 Min.) zu erläutern und zu begründen.

**Empfohlene Reihenfolge beim Einschätzen/Planen (vor dem Ausführen):**
1. Dateityp/-format bestimmen (Endung, `file`-Befehl, ggf. Hex-Header ansehen)
2. Passendes Extraktionswerkzeug wählen → Hash/Struktur gewinnen
3. Verfügbare Kontextinformationen sammeln (Policy, Personenprofil, gefundene Fragmente, Namensmuster)
4. Angriffsstrategie ableiten: reines Wörterbuch vs. Maske vs. Hybrid vs. Kombinatorik – **einfachste plausible Annahme zuerst**
5. Nur technisch sinnvolle, duplikatfreie Kandidaten generieren, nach abnehmender Wahrscheinlichkeit
6. Ausführen, Dauer/Ergebnis notieren, bei Misserfolg Annahme verwerfen und nächstplausiblen Ansatz probieren

---

## 9. Rechtlicher Rahmen (Kurzfassung)

> „Wer unbefugt sich oder einem anderen Zugang zu Daten, die nicht für ihn bestimmt und die gegen unberechtigten Zugang besonders gesichert sind, unter Überwindung der Zugangssicherung verschafft, wird mit Freiheitsstrafe bis zu drei Jahren oder mit Geldstrafe bestraft." — § 202a Abs. 1 StGB

Alle hier beschriebenen Techniken sind ausschließlich im Rahmen des durch die Veranstaltung freigegebenen Übungs-/Prüfungskontexts (eigene bzw. explizit zugewiesene Übungsdateien) anzuwenden.
