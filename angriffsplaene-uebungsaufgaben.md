# Angriffseinschätzung & -planung – Übungsaufgaben Passwortwiederherstellung

> W3WI_SE411, DHBW Mannheim – Übungsaufgaben zum bewerteten Lab „Passwortwiederherstellung".
> Für jede Aufgabe: **Einschätzung → geplanter Angriff → Begründung**, wie im Prüfungsgespräch gefordert. Tatsächliches Passwort, verwendeter finaler Befehl und Dauer sind als Platzhalter markiert und während der Prüfung anhand der real vorliegenden Dateien auszufüllen – die hier vorbereiteten Annahmen sind Planungsgrundlage, keine vorab bekannten Lösungen.
>
> Werkzeug-/Modus-Referenz: siehe [`hashcat-john-cheatsheet.md`](./hashcat-john-cheatsheet.md).

---

## 1. Numbers\<X> Datei

**Gegeben:** Keine Informationen zu Passwort oder Hintergrund. Hinweis: Falls `Number<X>` nicht knackbar, alternativ `Poem.pages` versuchen. Nur **eine** beliebige `Number<X>`-Datei bearbeiten – Komplexität ist bei allen identisch.

**Einschätzung:**
- Dateiformat: Apple **Numbers** (iWork) → Extraktion mit `iwork2john.py`, Hashcat-Modus `23300`.
- Keine Kontextinformationen vorhanden → nur allgemeine Best Practices (häufige Passwörter, Musterpasswörter) anwendbar, kein zielgerichteter Wortschatz.
- Der Hinweis auf `Poem.pages` legt nahe, dass **dasselbe Passwort möglicherweise für beide Dateien wiederverwendet** wurde (Password-Reuse) – die andere Datei könnte leichter/schneller angreifbar sein oder zusätzliche Klartext-Hinweise liefern.

**Geplanter Angriff:**
```bash
iwork2john.py "Number<X>.numbers" > number.hash
hashcat -m 23300 number.hash -a0 /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
# falls erfolglos:
hashcat -m 23300 number.hash -a3 '?a?a?a?a?a?a?a?a' --increment
```
Parallel/alternativ: `Poem.pages` mit denselben Mitteln angreifen (ebenfalls iWork-Format, Modus `23300`) – bei Erfolg das dort gefundene Passwort zuerst gegen `Number<X>` testen.

**Begründung:** Ohne Kontext ist ein reiner Wörterbuchangriff mit Regelsatz die effizienteste erste Wahl (deckt die meisten real genutzten schwachen Passwörter ab). Ein inkrementeller Maskenangriff dient als Fallback für kurze, zufällige Passwörter. Die explizite Erwähnung der zweiten Datei im Aufgabentext ist ein Hinweis, den Aufwand nicht zu duplizieren, sondern Password-Reuse auszunutzen.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 2. Hurdle.jpg.7z

**Gegeben:** Verschlüsseltes, komprimiertes 7z-Archiv. Aus einer wiederhergestellten gelöschten Datei `Passworte.txt` liegen fünf Kandidaten vor: `Der Lauf`, `Der Flug`, `Der Gesang`, `Der Fund`, `Der Stand`.

**Einschätzung:**
- Extraktion mit `7z2john.pl`, Hashcat-Modus `11600`.
- Fünf sehr konkrete Kandidaten sind gegeben → klassischer, kleiner Wörterbuchangriff, kein Brute-Force nötig. Offene Fragen: Leerzeichen enthalten oder nicht (Policies erlauben oft keine Leerzeichen), Groß-/Kleinschreibung, ggf. Kombination der beiden Wörter ohne Leerzeichen (`DerLauf`).

**Geplanter Angriff:**
```bash
7z2john.pl Hurdle.jpg.7z > hurdle.hash
sed -E "s/^[^:]+://" hurdle.hash > hurdle.hash.clean   # Dateinamen-Präfix entfernen, falls vorhanden

# Basiswortliste aus den 5 Kandidaten in Original- und Leerzeichen-freier Form
printf '%s\n' "Der Lauf" "Der Flug" "Der Gesang" "Der Fund" "Der Stand" \
              "DerLauf" "DerFlug" "DerGesang" "DerFund" "DerStand" > candidates.txt

hashcat -m 11600 hurdle.hash.clean -a0 candidates.txt -r /usr/share/hashcat/rules/best64.rule
```

**Begründung:** Bei einer derart kleinen, expliziten Kandidatenmenge ist ein gezielter Wörterbuchangriff (statt Brute-Force) die einzig sinnvolle Wahl – die Trefferwahrscheinlichkeit pro Kandidat ist hoch, die Suchzeit vernachlässigbar. `best64.rule` deckt gängige Case-/Suffix-Varianten ab, falls das Passwort leicht abgewandelt ist.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 3. Star.pdf

**Gegeben:** Verschlüsseltes PDF. Bekannt: Passwörter der Zielperson(en) bestehen aus großen deutschen Städtenamen, ergänzt um Zeichen zur Erfüllung der App-Policy. Policy: mind. 2 Großbuchstaben, mind. 2 Kleinbuchstaben, mind. 4 Ziffern, mind. 4 Sonderzeichen, Mindestlänge 16. Sonderzeichen praktisch immer `$`, `€` oder `!`, oft wiederholt. Aktuelle Jahreszahlen üblich. Vermuteter Aufbau: `<Jahreszahl><Stadt1><Stadt2><Sonderzeichen>`.

**Einschätzung:**
- Extraktion mit `pdf2john.pl`, Modus je nach PDF-/Acrobat-Version (`10500`/`10600`/`10700` – aus `pdf2john`-Output oder `hashcat --identify` ablesen).
- Sehr konkretes Strukturwissen → klassischer, mehrstufig kombinierter Angriff statt Brute-Force über den vollen 16-Zeichen-Raum (wäre praktisch aussichtslos).

**Geplanter Angriff (mehrstufig, analog Folien-Szenario 6+7):**
```bash
pdf2john.pl Star.pdf > star.hash

# 1) Liste großer deutscher Städte (kuratiert)
cat > cities.txt <<'EOF'
Berlin
Hamburg
Muenchen
Koeln
Frankfurt
Stuttgart
Duesseldorf
Dortmund
Essen
Leipzig
Bremen
Dresden
Hannover
Nuernberg
Duisburg
EOF

# 2) Kreuzprodukt Stadt1 x Stadt2 (ohne Trennzeichen, wie im vermuteten Muster)
hashcat --stdout cities.txt cities.txt -j '$-' > citycity_raw.txt   # -j nur zur Kontrolle, danach Trenner wieder entfernen
# alternativ direkt ohne Trenner:
hashcat --stdout cities.txt cities.txt > citycity.txt

# 3) Jahreszahlen als kleine, explizite Liste (kein Brute-Force nötig)
printf '%s\n' 2020 2021 2022 2023 2024 2025 2026 > years.txt

# 4) Kreuzprodukt Jahr x (Stadt1Stadt2)
hashcat -a1 --stdout years.txt citycity.txt > yearcitycity.txt

# 5) Eigene Regel für die wiederholten Sonderzeichen (4x $, 4x €, 4x !) ans Ende anhängen
cat > special_append.rule <<'EOF'
$$ $$ $$ $$
$€ $€ $€ $€
$! $! $! $!
EOF

# 6) Finaler Angriff
hashcat -m 10500 star.hash yearcitycity.txt -r special_append.rule
```

**Begründung:** Die Policy und das bekannte Muster erlauben es, den riesigen theoretischen Suchraum (16 Zeichen, Zeichensatz `?a`) auf eine kleine, gezielte Kombinatorik zu reduzieren – exakt die im Kurs vermittelte Vorgehensweise „Kontextinformationen einfließen lassen, nur sinnvolle Kandidaten testen". Ein reiner Maskenangriff über 16 Stellen wäre trotz bekannter Zeichenklassen praktisch nicht in vertretbarer Zeit durchführbar; die Kombinatorik aus Städtenamen und Jahr macht die Aufgabe handhabbar.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 4. MySheet

**Gegeben:** Aus einem Notizbuch gefundene Passwörter derselben Person deuten darauf hin: nur reguläre Buchstaben, korrekte Groß-/Kleinschreibung bei Eigennamen (z. B. `Frankfurt`), Wörter werden teils zusammengezogen (`HausMaus`, `AffeAffe`, `alleLieben`), Mindestlänge 8 Buchstaben.

**Einschätzung:**
- Dateiformat vor Ort prüfen (Endung der tatsächlichen Datei ansehen, vermutlich ebenfalls ein iWork-Dokument oder eine Tabellenkalkulation) → passendes `*2john`-Skript und Hashcat-Modus daraus ableiten (siehe Cheatsheet, Abschnitt 5).
- Muster zeigt drei Fälle: (a) Wortverdopplung identisch (`AffeAffe`), (b) zwei unterschiedliche Wörter kombiniert (`HausMaus`), (c) gemischte Groß-/Kleinschreibung an der Wortgrenze (`alleLieben` – erstes Wort klein, zweites groß). Reiner Buchstaben-Zeichensatz, keine Ziffern/Sonderzeichen.

**Geplanter Angriff:**
```bash
# Basis: kuratierte Liste kurzer, gebräuchlicher deutscher Wörter (Nomen, Verben) aus Wörterbuch/Notizbuch-Kontext
# 1) Identische Verdopplung über Regel "d"
echo 'd' > dup.rule
hashcat -m <passender_modus> mysheet.hash -a0 words.txt -r dup.rule

# 2) Kreuzprodukt zweier unterschiedlicher Wörter (a la Folien-Szenario 6)
hashcat --stdout words.txt words.txt > wordword.txt

# 3) Case-Varianten (Szenario 5: cd/dc/d-Regeln) auf die Kombinationen anwenden
hashcat -m <passender_modus> mysheet.hash wordword.txt -r case.rule
```

**Begründung:** Die drei im Notizbuch beobachteten Muster (Verdopplung, Wortkombination, gemischte Großschreibung) lassen sich direkt in Hashcat-Regeln bzw. eine Kombinatorik-Wortliste übersetzen – deutlich zielgerichteter als ein allgemeiner Wörterbuchangriff mit `rockyou.txt`, da die Struktur (reine Buchstaben, Wortpaare) bereits bekannt ist.

**Offener Punkt:** Exaktes Dateiformat von „MySheet" vor Ort verifizieren, um Extraktionstool/Hashcat-Modus final festzulegen.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 5. Java Hashcodes

**Gegeben:** Eine Software hat fälschlicherweise Javas `hashCode()`-Funktion zum „Hashen" von Passwörtern verwendet. Eine Liste extrahierter Hashwerte liegt in der Datei `JavaHashcodes`. Aufgabe: **alle** Passwörter wiederherstellen.

**Einschätzung:**
- `Object.hashCode()` in Java ist **kein kryptografischer Hash**, sondern ein einfaches 32-Bit-Verfahren (bei `String` z. B. `s[0]*31^(n-1) + s[1]*31^(n-2) + ... + s[n-1]`) – hochgradig kollisionsanfällig und extrem schnell zu berechnen.
- Hashcat unterstützt dies nativ: Modus `18700` (Java Object hashCode()).
- Da explizit **alle** Passwörter verlangt sind: die Liste als Multi-Hash-Datei (eine Zeile pro Hash) an Hashcat übergeben, statt einzeln.

**Geplanter Angriff:**
```bash
# JavaHashcodes ggf. auf ein Hashwert-pro-Zeile-Format bringen
hashcat -m 18700 JavaHashcodes -a0 /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
# ergänzend, da hashCode() so schwach/kollisionsanfällig ist, lohnt zusätzlich ein kurzer Brute-Force:
hashcat -m 18700 JavaHashcodes -a3 '?a?a?a?a?a?a?a' --increment
hashcat --show -m 18700 JavaHashcodes   # alle bereits geknackten Hashes anzeigen
```

**Begründung:** Wegen der geringen Rechenkosten von `hashCode()` und der bekannten Kollisionsanfälligkeit ist selbst ein Brute-Force über mehrere Zeichenlängen in kurzer Zeit machbar – ergänzend zum Wörterbuchangriff, um auch zufällige/kurze Passwörter sowie Kollisionen (ein gefundener String muss nicht das Originalpasswort sein, erzeugt aber denselben Hash und ist damit für die Aufgabe „Wiederherstellung des Passworts" i. d. R. ausreichend) abzudecken. `--show` konsolidiert die Ergebnisse für alle Zeilen der Liste.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwörter: `___` · Dauer: `___`

---

## 6. Max Mueller (KeePass, `.kdbx`)

**Gegeben:** Passwort für `Max Mueller.kdbx` wiederherstellen. Unterstützend liegt eine Profilbeschreibung `Max Mueller.md` vor.

**Einschätzung:**
- Extraktion mit `keepass2john`, Hashcat-Modus `13400` (ggf. `29700`, falls reine Keyfile-Variante ohne Passwort – hier aber Passwort gesucht, also `13400`).
- Die beigelegte Profilbeschreibung ist der zentrale Hinweis: klassischer Fall für **kontextbasiertes Wörterbuch** aus persönlichen Informationen (Namen, Geburtsdatum, Haustiere, Hobbys, Adresse, Arbeitgeber – siehe Kursfolien „Kontextinformationen").

**Geplanter Angriff:**
```bash
keepass2john "Max Mueller.kdbx" > mm.hash
sed -E "s/^[^:]+://" mm.hash > mm.hash.clean

# 1) Personalisierte Wortliste aus Max Mueller.md ableiten: Namen, Orte, Daten, Hobbys, Spitznamen
#    -> manuell/mit grep/ggrep relevante Substantive & Eigennamen extrahieren, in profile_words.txt sammeln

# 2) Dictionary-Angriff mit Case-/Digit-Regeln (Geburtsjahr, typische Suffixe)
hashcat -m 13400 mm.hash.clean -a0 profile_words.txt -r /usr/share/hashcat/rules/best64.rule

# 3) Hybrid: Profil-Wort + Jahreszahl (z. B. Geburtsjahr aus dem Profil)
hashcat -m 13400 mm.hash.clean -a6 profile_words.txt '?d?d?d?d'
```

**Begründung:** Die gezielte Bereitstellung einer Profilbeschreibung ist ein klares didaktisches Signal, dass hier – anders als bei „Numbers\<X>" – **Social-Engineering-artige Kontextnutzung** die entscheidende Strategie ist, statt generischer Wortlisten. Das entspricht direkt der Kursaussage, dass Kontextinformationen (Namen, Geburtsort, private Umgebung) in die Kandidatengenerierung einfließen sollen.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 7. Password.pages / Passwords.pages

**Gegeben:** Datei `Password.pages` („vielversprechend klingender" Name), keine weiteren Kontextinformationen.

**Einschätzung:**
- Apple **Pages**-Dokument (iWork) → `iwork2john.py`, Hashcat-Modus `23300` (identisches Verfahren wie bei „Numbers\<X>" und ggf. „Poem.pages").
- Kein Kontext gegeben → Standard-Best-Practices, evtl. lohnt ein Blick, ob dasselbe Passwort wie bei „Numbers\<X>"/„Poem.pages" wiederverwendet wurde, falls diese Aufgaben zusammenhängen (in der Prüfung verifizieren, ob es sich um dieselbe fiktive Zielperson handelt).

**Geplanter Angriff:**
```bash
iwork2john.py Password.pages > password_pages.hash
hashcat -m 23300 password_pages.hash -a0 /usr/share/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule
# Fallback: bereits in anderen Teilaufgaben gefundene Passwörter dieser Zielperson zuerst testen (Password-Reuse)
```

**Begründung:** Ohne spezifischen Kontext ist der Standard-Wörterbuchangriff mit Regelsatz die effizienteste erste Maßnahme; die Cross-Referenz zu bereits geknackten Passwörtern anderer Teilaufgaben ist naheliegend, falls die Übung dieselbe Person durchgängig verwendet.

**Ergebnis:** *(während der Prüfung ausfüllen)* Passwort: `___` · Dauer: `___`

---

## 8. Personal Information

**Gegeben:** `personal_information.aes256cbc_sha1.encrypted` (verschlüsselt) sowie `personal_information.aes256cbc_sha1.password_candidates.txt` (Kandidatenliste). Aufgabe: (1) ermitteln, welche Software wahrscheinlich zur Erzeugung verwendet wurde, (2) prüfen, ob das Passwort in der Liste enthalten ist, (3) ggf. entschlüsseln.

**Einschätzung – Software:**
Der Dateiname kodiert selbst Cipher (`aes256cbc`) und KDF-Digest (`sha1`) – diese „selbstdokumentierende" Namenskonvention ist typisch für einen direkten Aufruf von **OpenSSLs `enc`-Kommandozeilenwerkzeug**:
```bash
openssl enc -aes-256-cbc -md sha1 -in personal_information.txt -out personal_information.aes256cbc_sha1.encrypted -pass pass:<Kandidat>
```
GUI-Verschlüsselungsprogramme (VeraCrypt, 7-Zip-AES, Pages/Numbers-Schutz etc.) benennen Ausgabedateien nicht nach Cipher+Digest – das ist ein Skript-/CLI-Muster.

**Geplanter Angriff (kein Hashcat, da kein Hash sondern direkte Verschlüsselung):**
```bash
while IFS= read -r cand; do
  if openssl enc -d -aes-256-cbc -md sha1 \
       -in personal_information.aes256cbc_sha1.encrypted \
       -pass "pass:${cand}" \
       -out /tmp/pi_test.out 2>/dev/null; then
    echo "Treffer: ${cand}"
    file /tmp/pi_test.out
    head -c 200 /tmp/pi_test.out   # Plausibilitätscheck: lesbarer Klartext?
  fi
done < personal_information.aes256cbc_sha1.password_candidates.txt
```

**Begründung:** Da bereits eine konkrete, vermutlich überschaubare Kandidatenliste vorliegt, ist ein direkter Entschlüsselungs-Verifikationslauf (statt Hash-Cracking) der richtige und schnellste Weg – exakt das im Kurs betonte Prinzip „keine Duplikate testen, nur sinnvolle Kandidaten in absteigender Wahrscheinlichkeit". Ein `bad decrypt`/Padding-Fehler von OpenSSL dient als zuverlässiges Ausschlusskriterium für falsche Kandidaten; der Dateiinhalt wird zusätzlich auf Plausibilität geprüft, um seltene falsch-positive Paddings auszuschließen.

**Ergebnis:** *(während der Prüfung ausfüllen)* Verwendete Software: `___` · Passwort: `___` · Dauer: `___`

---

## Zusammenfassung: Werkzeug pro Aufgabe

| Aufgabe | Extraktion | Hashcat-Modus | Angriffstyp |
|---|---|---|---|
| Numbers\<X> | `iwork2john.py` | `23300` | Wörterbuch → Maske (Fallback) |
| Hurdle.jpg.7z | `7z2john.pl` | `11600` | Kleines gezieltes Wörterbuch |
| Star.pdf | `pdf2john.pl` | `10500`/`10600`/`10700` | Kombinatorik (Stadt×Stadt×Jahr) + Regel |
| MySheet | *(vor Ort klären)* | *(vor Ort klären)* | Wortkombinatorik + Case-Regeln |
| Java Hashcodes | – (Wert direkt) | `18700` | Wörterbuch + kurzer Brute-Force |
| Max Mueller.kdbx | `keepass2john` | `13400` | Kontextbasiertes Wörterbuch (Profil) |
| Password.pages | `iwork2john.py` | `23300` | Wörterbuch, ggf. Password-Reuse |
| Personal Information | – (keine Hash-Extraktion) | – | Direkte Entschlüsselungsprüfung (`openssl enc`) |
