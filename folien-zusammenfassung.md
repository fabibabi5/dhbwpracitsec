# Foliensammlung – Zusammenfassung: Passwortsicherheit & Passwortwiederherstellung

> W3WI_SE411 – Forschungsseminar Informatik / Advanced Practical IT Security, DHBW Mannheim, Prof. Dr. Michael Eichberg.
> Zusammenfassung der beiden Foliensätze **„Passwortsicherheit"** (v2.2.3.1) und **„Passwortwiederherstellung"** (v2.1.0.1), die gemeinsam die fachliche Grundlage für das 1. Semester und das bewertete Lab „Passwortwiederherstellung" bilden.
> Quellen: `delors.github.io/sec-passwortsicherheit` · `delors.github.io/sec-passwortwiederherstellung`

---

# Teil 1 – Passwortsicherheit

## 1.1 Einleitung / Kontext

### Verwendung von Passwörtern
Klassische Passwörter sind trotz jahrelanger Bestrebungen, sie zurückzudrängen, weiterhin allgegenwärtig: Smartphones, Cryptosticks, Server-/Computer-Logins, verschlüsselte Dateien und Datenträger (VeraCrypt, FileVault). Eine unmittelbare Ablösung ist nicht erkennbar; Biometrie ist meist **Ergänzung**, kein Ersatz.

**Rechtlicher Hinweis (Stand 2025, Deutschland):** Ein Beschuldigter kann gezwungen werden, sein Smartphone per Face-Unlock zu entsperren (Duldungspflicht), ein Passwort muss er dagegen nicht preisgeben (Schutz vor Selbstbelastung, kein direktes Zwangsmittel). Diese Asymmetrie ist ein praktisches Argument für Passwörter gegenüber reiner Biometrie, wenn Schutz vor staatlichem Zugriff relevant ist.

### Aktualität des Themas
- **Password Spraying:** Microsoft meldete (19.01.2024, Washington Post), dass russische Hacker per Password Spraying über ein altes Testkonto Zugriff auf Firmen-E-Mails erlangten. *(Password Spraying: wenige, sehr gebräuchliche Passwörter gegen viele Konten testen, statt viele Passwörter gegen ein Konto – umgeht Kontosperren nach Fehlversuchen.)*
- **Angriffe auf Passwörter:** Eine gepatchte Outlook-Schwachstelle konnte NTLMv2-Hashes leaken; zwei verwandte Angriffswege blieben laut The Hacker News (29.01.2024) zunächst ungepatcht.
- **Leaks:** „RockYou2024" – ca. 9,95 Mrd. eindeutige Klartext-Passwörter, im Juli 2024 in einem Hackerforum veröffentlicht (Quelle: PCMag).

### Ist Passwortwiederherstellung „trivial"?
- **Kaspersky-Studie (21.06.2024, golem.de):** 59 % von 193 Mio. echten, **gesalzenen** MD5-Passwörtern aus dem Darknet ließen sich mit einer RTX 4090 per Brute-Force in **unter 60 Minuten** knacken.
- **PassGAN-Studie (Home Security Heroes, 2023, 15,68 Mio. Passwörter):** KI-gestützte Cracking-Zeitschätzung, abhängig von Länge und Zeichenraum:

| Länge | Nur Zahlen | Zahlen+Groß+Klein+Symbole |
|---|---|---|
| 8 Zeichen | instant | 7 Stunden |
| 12 Zeichen | 25 Sekunden | 30.000 Jahre |
| 18 Zeichen | 22 Mio. Jahre | 6 Quintillionen Jahre (6Qn) |

Die Tabelle verdeutlicht: **Länge** wirkt sich um Größenordnungen stärker aus als reine Zeichenraum-Erweiterung bei kurzen Passwörtern – ein zentrales Argument für die NIST-Empfehlung „Länge statt Komplexität" (siehe 1.5).

Selbsteinschätzungs-Tool: `securityhero.io/ai-password-cracking` (Testeingaben `start`, `Start`, `StartStart`, `startstart!` zur kritischen Reflexion der Tool-Bewertung – z. B. wie stark reine Großschreibung oder Wiederholung eines Wortes das Ergebnis beeinflusst).

---

## 1.2 Salting und Peppering

### Problem ohne Salt
Werden Passwörter direkt gehasht, führt ein identisches Passwort bei zwei Nutzern zu identischem Hash (Beispiel: Alice und Bob mit `DHBWMannheim` → gleicher `sha256_crypt`-Hash). Das erlaubt Angreifern, Hash-zu-Passwort-Zuordnungen über mehrere Konten/Systeme hinweg wiederzuverwenden.

### Lösung: Salt
Jedes Passwort erhält einen **einzigartigen, zufälligen Salt**, sodass gleiche Passwörter unterschiedliche Hashes ergeben (Beispiel: `salt='0123456'` bei Alice vs. `salt='1234567'` bei Bob → unterschiedliche Hashes trotz gleichem Passwort).

Ein Salt verhindert **Rainbow-Table-Angriffe** (vorberechnete Hash→Passwort-Tabellen) – da diese Tabellen nur für einen festen Salt gültig wären, macht ein individueller Salt pro Nutzer sie praktisch nutzlos. Wegen der breiten Verwendung von Salts sind Rainbow-Table-Angriffe heute fast nur noch historisch relevant.

**Eigenschaften eines guten Salts:**
- ausreichend lang (mind. 16 Zeichen/Byte)
- darf nicht wiederverwendet werden
- wird vor oder nach dem Passwort angehängt, bevor gehasht wird
- unterliegt (eigentlich) keinen Geheimhaltungsanforderungen
- wird üblicherweise **zusammen** mit dem Passwort-Hash gespeichert (bei Dateien: unverschlüsselt mitgespeichert)

⚠️ Gelingt einem Angreifer der Zugriff auf die Datenbank (z. B. via SQL-Injection), erhält er damit automatisch auch die Salts und kann direkt mit der Wiederherstellung beginnen.

### Lösung: Pepper (Secret Key)
Geht wie der Salt in den Hashvorgang ein, wird aber **nicht** zusammen mit den Passwort-Hashes gespeichert – dadurch bleibt ein reiner Datenbank-Zugriff (ohne Zugriff auf den Pepper-Speicherort) weiterhin unzureichend für einen Angriff. Möglicher Speicherort: Hardware-Sicherheitsmodul (Secure Element, TPM), gelegentlich (teilweise) im Code/einer Konfigurationsdatei. Sollte zufällig, mind. 16 Byte lang und **pro Anwendungsinstanz einmalig** sein.

**Unterschied Salt vs. Pepper auf den Punkt gebracht:** Der Salt schützt gegen *Rainbow Tables und Cross-Account-Vergleich*, ist aber nicht geheim. Der Pepper schützt zusätzlich gegen einen *reinen DB-Kompromiss*, muss dafür aber geheim bleiben und getrennt vom DB-Zugriff verwahrt werden.

---

## 1.3 Sichere Hash-/Schlüsselableitungsfunktionen (KDFs)

| Funktion | Beispielverwendung |
|---|---|
| **Argon2** | z. B. LUKS2 |
| **bcrypt** | basiert auf Blowfish, z. B. OpenBSD |
| **scrypt** | z. B. ergänzend beim Passwort-Hashing auf Smartphones |
| **yescrypt** | z. B. moderne Linux-Distributionen |
| **PBKDF2-HMAC-SHA256** | z. B. Ethereum Wallets |

*Bemerkung:* „Hashwerte" von Passwörtern werden in Datenbanken/Dateien häufig Base64-kodiert gespeichert (reine Darstellungsform, keine zusätzliche Sicherheit).

Gemeinsames Prinzip aller KDFs: Sie machen die Hash-Berechnung absichtlich **langsam/aufwendig** (viele Iterationen bzw. hoher Speicherbedarf), um Brute-Force-Angriffe drastisch zu verlangsamen – im Gegensatz zu schnellen, für Passwörter ungeeigneten Hashfunktionen wie reinem SHA-256 oder MD5.

### PBKDF2 (Password-Based Key Derivation Function 2)
Dient der Ableitung eines Schlüssels aus einem Passwort; Ergebnis wird zusammen mit Salt und Iterationszähler gespeichert.

$$DK = \text{PBKDF2}(PRF, Password, Salt, c, dkLen)$$

- **PRF:** Pseudozufallsfunktion, typischerweise ein HMAC
- **Password:** Masterpasswort
- **Salt:** der zu verwendende Salt
- **c:** Anzahl der Runden (Iterationen)
- **dkLen:** Bitlänge des abgeleiteten Schlüssels

PBKDF2 übernimmt **nicht** das eigentliche Hashen, sondern das Iterieren/Key-Stretching über eine zugrundeliegende PRF (HMAC).

**OWASP-Empfehlung:** für PBKDF2-HMAC-SHA512 mind. **600.000 Iterationen**.

```python
from passlib.crypto.digest import pbkdf2_hmac
pbkdf2_hmac("sha256",
    secret=b"MyPassword",
    salt=b"JustASalt",
    rounds=1,   # ein realer Wert sollte >> 500.000 sein
    keylen=32)
```

**Berechnung der ersten Runde:** Bei genau einer Runde und passenden Blockgrößen entspricht das PBKDF2-Ergebnis der reinen HMAC-Berechnung, wenn der Salt um die Blocknummer (`\x00\x00\x00\x01`) ergänzt wird. Die Folien zeigen dies exemplarisch als manuelle Python-Implementierung (XOR von ikeypad/okeypad mit `0x36`/`0x5c`, zwei SHA-256-Runden) im Vergleich zur Standard-`hmac`-Bibliotheksfunktion – beide liefern dasselbe Ergebnis. Das illustriert, dass HMAC selbst intern bereits ein iteriertes Padding-Schema ist, auf dem PBKDF2 als weitere Iterationsschicht aufsetzt.

### Linux Unified Key Setup (LUKS)
LUKS2 nutzt standardmäßig **Argon2** als KDF, was GPU-Beschleunigung praktisch verhindert (Zitat Elcomsoft: nur ca. **2 Passwörter/Sekunde** auf einer Intel i7-9700K CPU – Argon2 ist absichtlich speicherintensiv konzipiert, was GPUs mit vielen schwachen Kernen, aber begrenztem Speicher pro Kern, ausbremst).

**Beispieleffizienz eines Brute-Force-Angriffs auf LUKS2** (20 H/s): Das Testen aller 6-stelligen Passwortkandidaten würde ca. **1500 Jahre** dauern.

---

## 1.4 Aufbau menschlich vergebener Passwörter

Passwörter basieren häufig auf Kombinationen aus:

- **PINs:** `1111`, `1234`, `123456`, …
- **Tastaturwanderungen** (*keyboard walks*): `asdfg`, `q2w3e4r5t`, … (Muster folgt der physischen Tastaturanordnung, nicht dem Zeichensatz)
- **Patterns:** `aaaaa`, `ababab`, `abcabcabc`, …
- **Reguläre Wörter aus Wörterbüchern:** Duden, Webster, …
- **Kontextinformationen:**
  - szenetypisch, z. B. `acab`, `1888`, `1488` — die Folien erläutern hierzu per Fußnote, dass die Zahlenfolge `14`/`1488` ein bekannter numerischer Code ist, der auf ein 14-Wort-Motto einer rechtsextremen US-Terrororganisation („The Order") zurückgeht; als Beispiel dafür genannt, dass bestimmte Zahlenfolgen szenetypisch in Passwörtern auftauchen und bei forensischer/kontextbasierter Passwortwiederherstellung als Indiz dienen können
  - oder Marken (Gucci, Ferrari, …)
  - privates Umfeld: Namen von Kindern, Eltern, Haustieren, Geburtsort, Adresse, …

Diese Kategorien sind die Grundlage jeder kontextbasierten Wörterbuch-/Kandidatengenerierung (siehe 1.6) sowie der zielgerichteten Angriffe in der Übungsaufgaben-Sammlung.

---

## 1.5 Passwortrichtlinien

Moderne Passwortrichtlinien (*Password Policies*) sollen verhindern, dass ältere Leaks *direkt* wiederverwendet werden können.

**Typische Anforderungen:** Mindest-/Maximalzeichenzahl, Anzahl Ziffern/Sonderzeichen/Groß-Kleinschreibung, Zeichenvielfalt, Sperrlisten (bekannte Leaks/Wörterbücher).

- Extrembeispiel (spielerisch, zeigt die Absurdität übertriebener Komplexitätsregeln): [Password Game](https://neal.fun/password-game/)
- **NIST-Richtlinien (Kernpunkte):**
  - Mindestlänge von 8 Zeichen
  - **Keine Komplexitätsanforderung** – Länge ist der wichtigere Faktor (vgl. PassGAN-Tabelle in 1.1)
  - Leerzeichen sollen erlaubt sein (ermöglicht Passphrasen statt Einzelwörtern); wiederholte Leerzeichen können vor der Prüfung entfernt werden (Benutzerfreundlichkeit, verhindert versehentliche Tippfehler-Sperren)

**Beobachteter Realeffekt** (Beispiel eines Messengers mit Regel „1 Großbuchstabe, 1 Kleinbuchstabe, 2 Symbole, 2 Ziffern, 4 Buchstaben, 4 Nicht-Buchstaben"): Nutzer erweitern bestehende, einfache Passwörter mit minimalem Aufwand, z. B. `Password11##` → `Password12!!`. Das zeigt: strenge Komplexitätsregeln erhöhen nicht zwangsläufig die tatsächliche Entropie, sondern führen zu vorhersagbaren, minimal angepassten Mustern – ein wichtiges Argument sowohl für NIST' Kurswechsel als auch für die musterbasierten Angriffstechniken aus 1.6.

---

## 1.6 Vorgehensweise beim Testen/Generieren von Passwortkandidaten

Da ein vollständiger Brute-Force-Angriff meist unmöglich ist, gelten folgende Prinzipien:

- Verfügbare **Kontextinformationen** (aus 1.4) sollen einfließen.
- Es sollten nur **technisch sinnvolle** Passwörter getestet/generiert werden (passend zu Zeichensatz/-anforderungen der Zielanwendung, z. B. UTF-8/ASCII, erlaubte Zeichen von Smartphone/Cryptostick).
- Es sollten **keine Duplikate** getestet werden.
- Kandidaten in **absteigender Wahrscheinlichkeit** generieren/testen.
- Die Generierung selbst sollte **effizient** sein – ist der Generierungsalgorithmus langsamer als die Verifikation, wird nicht mehr die Hashrate zum Flaschenhals, sondern die (ineffiziente) Kandidatenerzeugung selbst.

*Hinweis:* Auf einer deutschen Mac-Standardtastatur lassen sich mit Shift/Alt/Alt+Shift ca. **192 verschiedene Zeichen** eingeben, ohne auf Unicode-Tabellen zurückzugreifen – relevant für die Festlegung realistischer Zeichensätze bei Maskenangriffen.

### Werkzeuge/Ansätze zur Passwortlisten-Generierung
- **Word Mangling:** Prince(processor), Markov-Modelle (OMEN), Hashcat-Regeln
- **Worteinbettungen (Wordembeddings)** zur Erweiterung von Kontextinformationen:
  - [RelatedWords.org](https://relatedwords.org) (basiert u. a. auf ConceptNet und WordEmbeddings)
  - [Reversedictionary.org](https://reversedictionary.org) (basiert auf WordNet, liefert ergänzende Ergebnisse)

### Markov-Ketten (Prinzip von OMEN)
Eine Markov-Kette beschreibt eine Sequenz möglicher Ereignisse, bei der die Wahrscheinlichkeit des nächsten Ereignisses **nur vom aktuellen Zustand** abhängt (Gedächtnislosigkeit höherer Ordnung wird ignoriert). OMEN lernt – z. B. aus Leaks – Wahrscheinlichkeiten für aufeinanderfolgende Bi-/Trigramme und generiert daraus Kandidaten in Wahrscheinlichkeitsreihenfolge.

**Beispiel aus den Folien:** Gegeben die Trainingswörter `lachen`, `sachen`, `last`, `muster` ergeben sich die Bigramme `2×la, 2×ch, 2×en, sa, 2×st, mu, er`. Auf das Bigramm `st` folgt im Trainingsmaterial entweder `er` oder das Wortende → generierbare neue Kandidaten: `laster`, `must` (Kombinationen, die im Trainingsmaterial selbst nicht vorkamen, aber aus den gelernten Übergangswahrscheinlichkeiten plausibel sind).

### PCFG (Probabilistic Context-Free Grammar)
Zerlegt beobachtete Passwörter in Strukturklassen (z. B. Wortteil + Zahlteil) und lernt Wahrscheinlichkeiten für Produktionsregeln:

| Nicht-Terminal | Produktion | Wahrscheinlichkeit |
|---|---|---|
| S | passwordT | 0.7 |
| S | secureT | 0.3 |
| T | 123 | 0.6 |
| T | 111 | 0.4 |

Kombinierbare Ableitungen (Wahrscheinlichkeiten multiplizieren sich): `password123` (0.7·0.6=0.42), `password111` (0.7·0.4=0.28), `secure123` (0.3·0.6=0.18), `secure111` (0.3·0.4=0.12) – Kandidaten werden in dieser absteigenden Wahrscheinlichkeitsreihenfolge generiert, was direkt dem Prinzip aus dem Abschnittsanfang entspricht.

### SePass: Semantic Password Guessing
Nutzt Worteinbettungen, um automatisch **semantisch verwandte** Wortkandidaten zu einem Basiswort zu identifizieren, per k-nn-Similarity-Search im Embedding-Raum – vermeidet dabei menschliche Voreingenommenheit bei der manuellen Auswahl verwandter Begriffe. Beispiele aus den Folien:

- Basis „echte" Passwörter `Ferrari01`, `!Audi!`, `Mercedes88`, `Bugatti666` → generierte Kandidaten: `Porsche`, `Mclaren`, `Lamborghini`, `Aston Martin` (erkennt den Themenbereich „Sportwagenmarken" automatisch)
- Basis `Luke2017`, `John1976`, `01Mark!` → je nach erkanntem Kontext zwei unterschiedliche Kandidatenlisten:
  - biblischer Kontext: `Matthew`, `Bible`, `Gospel`
  - Star-Wars-Kontext: `Leia`, `Darth Vader`, `Palpatine`

Dieses zweite Beispiel zeigt eine Grenze des Verfahrens: dieselben Eingabenamen (`Luke`, `John`, `Mark`) sind in mehreren semantischen Feldern plausibel – das System muss beide Interpretationen parallel verfolgen, statt sich vorzeitig auf eine festzulegen.

### Werkzeugvergleich (Diagramm „% Wiederhergestellt" vs. „Anzahl getesteter Kandidaten")
Die Folien zeigen eine aufsteigende Effizienzreihenfolge der vier Ansätze:
`PCFG` < `PCFG + OMEN` < `SePass PCFG` < `SePass PCFG + OMEN` (beste Trefferquote bei gegebener Kandidatenanzahl). Die Kombination aus semantischem Kontextwissen (SePass) und struktureller/Übergangswahrscheinlichkeit (OMEN) schlägt jeweils die Einzelverfahren.

---

## 1.7 Übung – Wiederherstellung eines Passworts (Aufgabe 4.1)

Gegeben ein MD5-Hash: `81dc9bdb52d04dc20036dbd8313ed055`
Hinweis: Das Passwort ist kurz, besteht nur aus Ziffern und ist sehr häufig.

```python
import hashlib
import binascii

hash = binascii.unhexlify('81dc9bdb52d04dc20036dbd8313ed055')

""" In some loop do: hashlib.md5(...).digest() """
```

*(Didaktischer Zweck: einfachste Form eines Brute-Force-Angriffs über einen kleinen, klar eingegrenzten Zeichenraum von Hand nachvollziehen, bevor Hashcat/John als Werkzeuge eingeführt werden – siehe Teil 2.)*

---

## 1.8 Schwachstellen in Passwort-Managern (aktuelles Beispiel)

Das BSI hat zusammen mit MGM Security Partners im Rahmen des Projekts „Codeanalyse von Open-Source-Software" (CAOS 3.0) zwei Passwort-Manager überprüft und wurde vor allem bei **Vaultwarden** fündig (Quelle: Heise.de, 15.10.2024):

- Vaultwarden sieht **keinen Offboarding-Prozess** für Mitglieder vor → der für den Datenzugriff nötige Master-Schlüssel wird beim Ausscheiden einer Person nicht ausgetauscht; die ausgeschiedene Person behält weiterhin kryptografischen Zugang.
- Das Admin-Dashboard ist anfällig für **HTML-Injection-Angriffe** (CVE-2024-39926, Risiko mittel).

Dieses Beispiel verdeutlicht, dass selbst bei technisch korrekt umgesetzter Kryptografie (Salting, KDFs) **organisatorische/prozessuale Lücken** (fehlender Schlüsselwechsel) die Gesamtsicherheit untergraben können – ein Aspekt, der über reine Hash-/KDF-Betrachtung hinausgeht.

---

# Teil 2 – Passwortwiederherstellung

## 2.1 Was ist Passwortwiederherstellung?

> **Definition:** Passwortwiederherstellung ist der Prozess, der dazu dient, ein nicht (mehr) vorhandenes Passwort wiederzuerlangen.

**Eingangsfragen der Veranstaltung** (Selbsteinschätzung der Vorkenntnisse):
- Wer hat schon einmal Passworte wiederhergestellt?
- Wer hat Erfahrung mit Linux?
- Wer hat Erfahrung mit Linux-Kommandozeilenwerkzeugen für die Verarbeitung von Textdateien?
- Wer hat Erfahrung mit regulären Ausdrücken?
- Wer hat Erfahrung mit Python?
- Wer hat Erfahrung mit Java (Reverse Engineering)?

---

## 2.2 Haftungsausschluss / Rechtlicher Rahmen

> Wer unbefugt sich oder einem anderen Zugang zu Daten, die nicht für ihn bestimmt und die gegen unberechtigten Zugang besonders gesichert sind, unter Überwindung der Zugangssicherung verschafft, wird mit Freiheitsstrafe bis zu drei Jahren oder mit Geldstrafe bestraft.
> — § 202a Abs. 1 StGB

**Fallbeispiel „Gericht sieht Nutzung von Klartext-Passwörtern als Hacken an"** (Heise.de, 19.01.2024): Ein Programmierer analysierte im Kundenauftrag eine Software und fand eine Sicherheitslücke, die Kundendaten eines Online-Shops offenlegte. Er kontaktierte die betroffene Firma – die die Lücke schloss, ihn aber anzeigte. Das Amtsgericht verurteilte ihn wegen unbefugten Zugriffs und Ausspähens von Daten nach § 202a StGB.

⚠️ **Relevanz:** Zeigt die rechtlichen Risiken beim (auch gut gemeinten) Testen/Aufdecken von Sicherheitslücken **ohne klare Erlaubnis** – wichtiger Kontrast zum kontrollierten, ausdrücklich autorisierten Rahmen des bewerteten Labs bzw. des späteren Pentestings im 2. Semester.

---

## 2.3 Grundlagen: Login-Passwort unter Linux wiederherstellen

### Hash finden
Login-Passwörter liegen unter Linux in `/etc/shadow`. Nach dem Nutzernamen folgt der Hashing-Algorithmus, danach die Parameter (insbesondere der Salt). Aktuell setzen die meisten Distributionen standardmäßig auf **yescrypt**.

| ID | Modus |
|---|---|
| `$5$` | SHA256crypt (veraltet) |
| `$6$` | SHA512crypt (in Ablösung) |
| `$y$` (bzw. `$7$`) | yescrypt |

```bash
$ sudo cat /etc/shadow
john:$6$zElzjLsMqi36JXWG$FX2Br1/[...].RxAHnNCBsqiouWUz751crHodXxs0iqZfBt9j40l3G0:19425:0:99999:7:::
```

Extraktion des Hashes für Hashcat:
```bash
$ echo -n '$6$zElzjLsMqi36JXWG$FX2Br1/[...].RxAHnNCBsqiouWUz751crHodXxs0iqZfBt9j40l3G0' > hash.txt
```

Angriff:
```bash
$ hashcat -m 1800 hash.txt -a 3 '?d?d?d?d?d?d'
```

### Prinzip: Systematisches Testen aller Kandidaten
Konzeptionell prüft Hashcat iterativ:
```
<extracted_hash> =? SHA512crypt(<SALT>, <PASSWORD_CANDIDATE>)
```
z. B. `"000000"` ✗, `"000001"` ✗, … bis `"123456"` ✓ – die eigentliche „Intelligenz" eines Cracking-Tools liegt also nicht im Vergleich selbst, sondern in einer möglichst effizienten, wahrscheinlichkeitsgeleiteten **Reihenfolge** der Kandidaten (siehe Teil 1.6).

**Nachvollziehen einer Hash-Berechnung** (Linux nutzt standardmäßig 5000 Runden):
```python
from passlib.hash import sha512_crypt

sha512_crypt.hash(
    "123456",
    salt="zElzjLsMqi36JXWG",
    rounds=5000)
```

### Werkzeuge/Quellen
- Hashcat
- John (the Ripper)
- Googeln
- KI-Assistenten (z. B. ChatGPT) – **zur Anleitung, nicht zur automatisierten Ausführung**

**Beispiel „Konversation mit ChatGPT" (23.08.2024):** Auf die Frage „Wie extrahiere ich den Hash eines Passworts eines Nutzers unter Ubuntu Linux?" lautete die (zusammengefasste) Antwort: Root-Rechte nötig, da `/etc/shadow` nur von root lesbar ist → Datei öffnen (`cat`, `less`, `grep`) → Zeile des gesuchten Nutzers suchen (Format `benutzername:$id$salt$hash:weitere_felder`) → Hash extrahieren, z. B.:
```bash
sudo grep 'username' /etc/shadow | cut -d: -f2
```

---

## 2.4 Hashes aus verschlüsselten Dateien/Datenträgern extrahieren

| Dateityp | Extraktionswerkzeug | Angriff |
|---|---|---|
| **PDF** | `pdf2john Document.pdf > Document.pdf.john` | direkt mit John, oder nach Entfernen des Headers (`sed -E "s/^[^:]+://"`) mit Hashcat |
| **LibreOffice (.odt)** | `libreoffice2john Document.odt` | Prefix/Suffix (nicht entschlüsselungsrelevant) müssen vor Hashcat-Nutzung entfernt werden (`sed -E -e 's/[^:]+://' -e 's/:::::[^:]+$//'`) |
| **Mac Disk Image (.dmg)** | `dmg2john Container.dmg > Container.dmg.john` | **nur John** hat Unterstützung für diesen Hash-Typ (`john --wordlist=/usr/share/wordlists/rockyou.txt`) |
| **USB-Stick / APFS-Volume** | `apfs2hashcat` (inkl. Kompilieren der Sourcen); Hash per Copy-Paste aus Logfile/Konsole (`apfs-dump-quick`) | `hashcat -m 18300 fv2.hashcat /usr/share/wordlists/rockyou.txt` |

**Hinweis:** Um die genaue Struktur eines Hashes zu verstehen, hilft ein Blick auf „Hashcat – Example Hashes" (Referenzliste aller unterstützten Formate mit Beispielwerten).

---

## 2.5 Hashcat – relevante Parameter

### Angriffsmodi

| Modus | Bedeutung |
|---|---|
| `-a0` | Angriff mit Wörterbuch (ggf. mit Regeln `-r`) |
| `-a1` | Kombinationsangriff – Kreuzprodukt zweier Wörterbücher |
| `-a3` | Brute-force-Angriff (Maskenangriff) |
| `-a6` | Hybridangriff – Wörterbuch und Maske |

### Eingebaute Zeichensätze (Brute-force)

| Platzhalter | Zeichensatz |
|---|---|
| `?l` | `abcdefghijklmnopqrstuvxyz` |
| `?u` | `ABCDEFGHIJKLMNOPQRSTUVWXYZ` |
| `?d` | `0123456789` |
| `?s` | `` !"$%&'()*+,-./:;<=>?@[]^_{|}~ `` |
| `?a` | `?l?u?d?s` |

Zusätzlich lassen sich bis zu vier eigene Zeichensätze (`?1`…`?4`) definieren, z. B. mit `-1 '$.!'`.

---

## 2.6 Übungsszenarien (Angriffsbeispiele aus den Folien)

### Szenario 1 – Eine PIN angreifen
5-stelliger, SHA256-gehashter PIN (`5_digits_pin.sha256`):
```bash
hashcat -m 1400 5_digits_pin.sha256 -a3 "?d?d?d?d?d"
```
`-m 1400`: SHA256-Modus · `-a3`: Maskenangriff · `"?d?d?d?d?d"`: 5 Ziffern.

### Szenario 2 – Einfaches Loginpasswort angreifen
SHA512crypt-Hash (`password.sha512crypt`):
```bash
hashcat password.sha512crypt -a0 /usr/share/wordlists/rockyou.txt
```
`-a0`: Wörterbuchangriff · Rockyou = Standard-Wörterbuch unter Kali Linux.

### Szenario 3 – Ein komplexeres Passwort angreifen
MD5-Hash (`password.md5`); reiner Rockyou-Angriff erfolglos:
```bash
hashcat -m 0 password.md5 \
  -a0 /usr/share/wordlists/rockyou.txt \
  -r /usr/share/hashcat/rules/best64.rule
```
`best64.rule`: hat sich in einem Wettbewerb als „bester" allgemeiner Regelsatz erwiesen (systematische Case-/Suffix-/Präfix-Variationen bekannter Wörter).

### Szenario 4 – Ein Passwort mit Salt angreifen
MD5-Hash `c84b5c34c9ff7d3431018d795b5975e5`, bekannter Salt `SALT`:
```bash
echo -n "c84b5c34c9ff7d3431018d795b5975e5:SALT" > salted.md5.hash
hashcat -m10 salted.md5.hash -a3 '?a?a?a?a'
```
**Lösung:** Passwort ist `Test`. Alternativ direkt Modus `-m0` (reines MD5) mit Kandidat `TestSALT` (Salt manuell angehängt statt über den separaten `-m10`-Mechanismus).

### Szenario 5 – Wörterbuch mit eigenem Regelsatz kombinieren
1. Fokussiertes Wörterbuch `candidates.txt` erzeugen (Duplikate durch Kleinschreibung vermeiden):
```bash
grep -Po "^[a-zA-Z]{3,4}(?=[^a-zA-Z])" /usr/share/wordlists/rockyou.txt \
  | tr [:upper:] [:lower:] \
  | sort -u \
  > candidates.txt
```
   ⚠️ Diese Operation zerstört eine ggf. nach Häufigkeit sortierte Reihenfolge des Original-Leaks (nach `sort -u` ist die Liste alphabetisch, nicht mehr nach Wahrscheinlichkeit sortiert).
2. Regelsatz `case.rule` mit drei Regeln, um alle Groß-/Kleinschreibungsvarianten abzudecken:

   | Regel | Beschreibung |
   |---|---|
   | `cd` | Erst Groß-/Kleinschreibung anpassen, dann duplizieren |
   | `dc` | Erst duplizieren, dann Groß-/Kleinschreibung anpassen |
   | `d` | Einfach nur duplizieren |
3. Angriff:
```bash
hashcat -m 1700 hash.sha125 candidates.txt -r case.rule
```
**Tipp:** Beherrschung regulärer Ausdrücke ist bei der Passwortrekonstruktion sehr hilfreich (Beispiel: 4-stellige Wörter aus Rockyou mittels Lookahead filtern → Passwort `TreeTree` wiederherstellbar).

### Szenario 6 – Kartesisches Produkt zweier Wörterbücher
Kontext (z. B. aus Social Engineering): Person pendelt gerne zwischen deutschen Großstädten → Kandidaten wie `BerlinHamburg`.
1. Fokussiertes Wörterbuch großer Städte per Googeln erstellen.
2. Wörterbuch mit sich selbst kombinieren:
```bash
hashcat -m 1400 hash.sha256 -a1 big_cities2.txt big_cities2.txt
```

### Szenario 7 – Wörterbuch mit Maske (Hybridangriff)
Bekannt: Passwörter enden auf vier Ziffern + zwei Sonderzeichen aus `$!.`; davor ein 4–8-stelliges Wort mit „liebe/love/luv".
```bash
grep -oE "[a-zA-Z]*[Ll]((uv)|(ove)|(iebe))[a-zA-Z]*" \
  /usr/share/wordlists/rockyou.txt | sort -u > candidates.txt

hashcat -m 1400 hash.sha256 candidates.txt \
  -a6 -1 '$.!' '?d?d?d?d?1?1'
```
Eigener Zeichensatz `-1 '$.!'`, referenziert als `?1` in der Maske.
**Beispiel:** Hash `b9cace43df57bc694498bf4d7434f45a8466c4a924f608d54fd279d24b3dc937` → Passwort `ILuvU2023!!`.

### Szenario 8 – Passwörter mit Muster (Buchstabenvervielfältigung)
Ziel: Wörter mit wiederholten Zeichen (z. B. `aaaaBBBBcccc`), max. 16 Zeichen, aufsteigend nach Länge sortiert, Nicht-Buchstaben entfernt:
```bash
grep -E "([a-zA-Z])\1{3,}" /usr/share/wordlists/rockyou.txt \
  | grep -E "^.{4,16}$" \
  | sed -E 's/[^a-zA-Z]//g' \
  | sort -u \
  | awk '{print length " " $1}' \
  | sort -n \
  | sed -E 's/^[0-9]+ //'
```
*Erweiterung:* Sortierung nach Häufigkeit der Muster statt nach Länge (relevanter für die Kandidaten-Priorisierung nach Wahrscheinlichkeit, siehe 1.6).

### Szenario 9 – Passwörter aus Fragmenten
Bekannt: Passwörter bestehen aus Fragmenten `ab`, `mem`, `li`, `xy`, beginnen mit einer Zahl, enden auf `.` oder `!`, Länge 6–16 Zeichen, Fragmente wiederholbar (Beispiel: `1ablixyxy.`).

**Vorgehen:**
1. Basiswörterbuch `base.txt` mit den Fragmenten anlegen.
2. Regeln für das Voranstellen/Anhängen der (Sonder-)Zeichen erstellen.
3. Aus dem Basiswörterbuch das finale Wörterbuch generieren (**Princeprocessor** – sehr schnell, Ausgabe kann direkt an Hashcat durchgereicht werden, ohne Zwischenwörterbuch zu speichern).
4. Angreifen:
```bash
princeprocessor --pw-min=6 --pw-max=16 base.txt \
  | hashcat -m 1400 hash.sha256 \
      -r number_prepend.rule \
      -r sc_append.rule
```
`number_prepend.rule`: `^0` … `^9` · `sc_append.rule`: `$.`, `$!`
**Beispiel:** Hash `8b11f8e8d487266a791d6d723a3e380c38f49679735a7f3395ace4302e83dd0e` → Passwort `8abxylixy.`

⚠️ Bei Kreuzprodukten von Regelsätzen ist darauf zu achten, keine (bzw. möglichst wenige) redundanten Regeln zu erzeugen (unnötig doppelte Kandidaten kosten Zeit, ohne die Trefferchance zu erhöhen – Verstoß gegen das „keine Duplikate"-Prinzip aus 1.6).

### Szenario 10 – Hashcat als Werkzeug zur Wörterbuchgenerierung
Ziel: Wörterbuch aus 3 Basiswörterbüchern (`base1.txt`, `base2.txt`, `base3.txt`), Teilworte durch `-` getrennt.
Beispiel: `base1.txt` = *Kuh, Schwein*; `base2.txt` = *Haus, Villa*; `base3.txt` = *Baum, Busch* → Ergebnis u. a. `Kuh-Haus-Baum`, …, `Schwein-Villa-Busch`.

```bash
# Schritt 1: Kreuzprodukt der ersten beiden Wörterbücher
hashcat --stdout base1.txt base2.txt -j '$-' > base1-base2.txt

# Schritt 2: Kreuzprodukt mit drittem Wörterbuch
hashcat --stdout base1-base2.txt base3.txt -j '$-' > final.txt
```
*(Dasselbe Vorgehen funktioniert auch, um ein Wörterbuch mit sich selbst zu kombinieren – vgl. Szenario 6.)*

Hashcat-Utilities bieten weitere effiziente Kombinationswerkzeuge; bei komplexeren Regeln ist der direkte `--stdout`-Modus jedoch oft sinnvoller/notwendiger als das Erzeugen expliziter Zwischenwörterbücher (spart Festplattenspeicher und I/O-Zeit bei sehr großen kombinatorischen Wörterbüchern).

---

## 2.7 Roter Faden: Zusammenhang beider Foliensätze

„Passwortsicherheit" liefert die **Theorie**: warum Passwörter trotz Salting/Peppering/KDFs angreifbar bleiben, wie Menschen tatsächlich Passwörter wählen (Teil 1.4–1.6) und wie sich daraus effiziente, wahrscheinlichkeitsgeleitete Kandidatengenerierung ableiten lässt (Markov/OMEN, PCFG, SePass).

„Passwortwiederherstellung" liefert das **praktische Gegenstück**: konkrete Linux-Tools (Hashcat, John), Extraktionswege für unterschiedliche Hash-/Container-Formate und die Übersetzung der theoretischen Prinzipien aus Teil 1 in konkrete `grep`/`sed`/`hashcat`-Befehlsketten (Szenarien 1–10).

Für das bewertete Lab ist genau dieses Zusammenspiel prüfungsrelevant: **Einschätzung** (welche Kontextinformationen/Muster aus Teil 1 liegen vor?) → **Planung** (welches Werkzeug/welcher Angriffsmodus aus Teil 2 passt dazu?) → **Durchführung** → **Begründung** (warum genau dieser Weg, welche Alternativen wurden verworfen?).

---

## Offene/unklare Punkte in den Originalfolien

- Mehrere Folien der Passwortwiederherstellung-Sammlung (u. a. Seiten 4–6, 9–12, 14–15, 19–20, 22–23, 29–30, 37–39 laut Foliennummerierung) enthalten laut PDF-Textextrakt weiteren Inhalt (Diagramme/Aufzählungen), der sich nicht zuverlässig rekonstruieren ließ – für Details ggf. Original-HTML-Folien konsultieren.
- Szenario 9 verweist im Originaldokument am Ende auf ein abgeschnittenes Beispiel („Kreuzprodukt aus einem Regelsatz für das optionale Anhängen einer Ziffer mit …") – Fortsetzung nicht vollständig erfasst.
