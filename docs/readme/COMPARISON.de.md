# eNGF und andere Werkzeuge

[English](../COMPARISON.md) | Deutsch | [Español](COMPARISON.es.md) | [Français](COMPARISON.fr.md) | [Italiano](COMPARISON.it.md) | [Polski](COMPARISON.pl.md) | [简体中文](COMPARISON.zh-Hans.md)

Dies ist eine Übersetzung. Maßgeblich ist die [englische Fassung](../COMPARISON.md).

Was eNGF und andere Netzwerkmonitore und Firewalls können, Funktion für Funktion.

**Lesen Sie dies zuerst.** Die Angaben zu anderen Produkten stammen von deren eigenen Websites, READMEs und Dokumentationen, gelesen am 26. Dezember 2026 (Egron am 28. Dezember), bei Open-Source-Produkten auch aus dem Quellcode: Ein „Nein“ kann sich dort allein auf den Code stützen. Am 31. Dezember 2026 wurden die Versionen und Preise aller zwölf erneut geprüft. Egron und Wiretap hatten neue Versionen, und die davon betroffenen Zeilen wurden aktualisiert. Vier Zeilen kamen an diesem Tag hinzu: unbekannte Verbindungen, während die App beendet ist, DNS-Aliasse, Warnungen vor ungewöhnlichem Verhalten und ein Server für KI-Apps. Keines der Produkte wurde für diese Seite installiert oder getestet. „Nicht angegeben“ bedeutet, dass die gelesenen Quellen nichts dazu sagen, nicht, dass die Funktion fehlt. Produkte ändern sich schnell: Prüfen Sie die Quelle, bevor Sie sich auf eine Zeile verlassen. Diese Seite wurde vom eNGF-Projekt geschrieben, lesen Sie sie also mit dieser Voreingenommenheit im Hinterkopf.

| Produkt | Gelesene Version | Quelle |
|---|---|---|
| eNGF | 0.6.1 | [README](README.de.md), [Funktionen](../FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, Dokumentation, Preisseite, Issues, Quellcode |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7. Dezember 2026) | Seiten zu Produkt, Bestellung und Versionshinweisen, Hilfe |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | Produktseite, README, Versionshinweise, Quellcode |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (vor 1.6.0 FreeSnitch) | 1.6.0 | README, Versionshinweise, Anleitung zur Befehlszeile, Quellcode |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, Dokumentation, Quellcode |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, Dokumentation, Quellcode |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, Quellcode |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | Funktionen, Änderungsprotokoll, Hilfe, die eigenen Vergleichsseiten |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | Startseite, FAQ, Hilfe, Lizenz, Versionshinweise |
| [TripMode](https://tripmode.ch/) | 3.2.6 | Startseite, Support, Seite im Mac App Store |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | Produktseite, Versionshinweise, Online-Hilfe (für Vallum 4 geschrieben) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | Seiten zu Produkt, Funktionen, Versionshinweisen und Vergleich |

## Grundlagen

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Quellcode | AGPL-3.0-or-later | AGPL-3.0-or-later | Kommerziell | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Preis | Kostenlos, Spenden | Kostenlos, einige Funktionen einmalig 14,99 $ für bis zu 5 Macs (19,99 $ ab 1. Januar 2027) | Einmalig 59 € für eine Lizenz (Preis der Geschenkkarte), 30 Tage Testzeit; ohne Lizenz läuft der Filter jeweils 3 Stunden | Kostenlos | Kostenlos | Kostenlos | Kostenlos | Kostenlos |
| Kommerzielle Nutzung | Ja | Ja | Ja, außer mit der Familienlizenz | Ja | Ja | Ja | Ja | Ja |
| System | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (Apple-Chips), Windows, Linux | macOS 13+ |
| Sprachen der Oberfläche | 7: Englisch, Chinesisch (vereinfacht), Französisch, Deutsch, Italienisch, Polnisch, Spanisch | 12 | Nicht angegeben | 13 | Englisch, Russisch | Englisch | 9 | Englisch |

Kostenpflichtige Werkzeuge:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Quellcode | AGPL-3.0-or-later | Kommerziell, geschlossen | Kommerziell | Kommerziell | Kommerziell | Kommerziell |
| Preis | Kostenlos, Spenden | Einmalig 29 $ für 2 Macs, 7 Tage Testzeit | Einmalig 9 $, 24 Stunden Testzeit | Kostenloser Modus nur mit der Live-Überwachung; Abo oder einmaliger Kauf auf Lebenszeit, 7 Tage Testzeit, auch in Setapp | 15 $, fünf Lizenzen 20 $, 15 Tage Testzeit | Kostenlos für nicht kommerzielle Nutzung mit weniger Funktionen, kostenpflichtige Versionen 10 $ und 25 $ (Familienpakete ab 15 $) |
| Kommerzielle Nutzung | Ja | Ja, außer mit der Familienlizenz (ein Haushalt) | Nicht angegeben; die Lizenz spricht von persönlicher Nutzung, 49 $ gelten für ein ganzes Team | Nicht angegeben; die Lizenz spricht von persönlicher Nutzung | Nicht angegeben; die Familienpakete der Bundles sind für nicht kommerzielle Nutzung | Nur kostenpflichtige Versionen, außer den Familienpaketen |
| System | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Sprachen der Oberfläche | 7: Englisch, Chinesisch (vereinfacht), Französisch, Deutsch, Italienisch, Polnisch, Spanisch | Englisch, Deutsch, Französisch, Japanisch | Nicht angegeben | Englisch, Französisch | Englisch, Italienisch, Spanisch | Nicht angegeben |

„Kostenpflichtige Funktion“ bedeutet, dass die kostenlose Version des Produkts sie nicht enthält. Bei Egron sind das mehr als ein Profil, der Profilwechsel nach Netzwerk, andere Blockierlisten als die integrierte, App-Gruppen, Regeln nach Zeitplan, das Importieren, Exportieren und Abonnieren von Regeln sowie der Export des Datenverkehrs. Wer Egron aus dem Quellcode baut, schaltet sie frei. Was der kostenlose Modus von TripMode auslässt, stammt aus einem Versionshinweis von 2021, der letzten gefundenen Seite, die dazu etwas sagt.

## Filterung und Regeln

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blockiert pro App unter macOS | Ja | Ja | Ja | Ja | Ja, im Firewall-Build | Ja | Nein, `pf` kann keinen Prozess zuordnen | Nein, `pf`-Regeln gelten für den ganzen Mac |
| Eingehende Verbindungen | Ja | Ja | Ja | Nein, nur ausgehende | Ja | Ja | Nein, die Regeln unter macOS blockieren ausgehenden Datenverkehr | Nein, die Regeln sind für ausgehende Verbindungen gemacht |
| Hält eine neue Verbindung an und fragt | Ja; ohne Antwort nach 2 Minuten blockiert, oder wie Sie es wählen | Ja; ohne Antwort nach 2 Minuten blockiert | Ja | Ja | Ja; ohne Antwort nach 60 Sekunden erlaubt | Ja | Nur Linux | Nur DNS-Anfragen, die an den eigenen DNS-Proxy gehen |
| Unbekannte Verbindungen, während die App beendet ist | Erlaubt, oder blockiert, wenn Sie das wählen | Erlaubt, oder blockiert, wenn Sie das wählen | Während eines macOS-Updates blockiert; sonst nicht angegeben | Erlaubt, dabei entsteht eine Regel zur späteren Prüfung | Erlaubt | Erlaubt, oder blockiert, wenn Sie das wählen | Fragt unter macOS nicht | Fragt nicht nach Verbindungen; der DNS-Proxy erlaubt die Anfragen, bei denen er fragen würde, oder lehnt sie im Modus „Silent Deny“ ab |
| Regeln nach Land | Ja | Ja | Nein | Nein | Nein | Nein | Nur eine Alarmregel, die danach die gesehene Adresse blockiert | Nein |
| Temporäre Regeln | Ja | Ja | Ja | Ja | Ja | Ja | Nein; eine Antwort für eine einzelne Verbindung nur unter Linux | In 0.2.4 nicht erstellbar; die Verbindungsfrage bietet einmal oder dauerhaft an |
| Profile, die automatisch wechseln | Nach Netzwerk (WLAN-Name oder Subnetz und Router), Ethernet, Telefon-Hotspot, VPN-Status, Zeitplan, Datenmenge des Tages oder während Anrufen | Nach WLAN-Name oder Ethernet (kostenpflichtige Funktion) | Nach Netzwerk (WLAN, Ethernet oder VPN) | Nein, Wechsel von Hand | Nach Netzwerk (Router) | Nach Netzwerk | Nach Netzwerk (WLAN-Name oder Router) | Nein, nur „Default“ wird durchgesetzt |
| Blockierlisten | Ja | Eine integrierte Tracker-Liste; andere per Abo oder Import (kostenpflichtige Funktion) | Ja | Eine Blockierliste und eine Erlauben-Liste pro Profil | Namen über den eigenen DNS-Proxy, Adressen aus Feeds über `pf`, beides mit aktiviertem „Enforcement“ (standardmäßig deaktiviert) | Ja, für jede App oder nur für Browser | Namen über den eigenen DNS-Proxy, Adress- und Domain-Feeds | Integrierte Listen, über den experimentellen DNS-Proxy |
| Blockierlisten folgen DNS-Aliassen (CNAME) | Ja, auf Wunsch (standardmäßig deaktiviert) | Nein | Nicht angegeben | Nein | Ja, im eigenen DNS-Proxy, mit aktiviertem „Enforcement“ | Nein | Nein | Nein |
| Regeln in der Reihenfolge von oben nach unten, wie bei Netzwerk-Firewalls | Optional | Nein, die spezifischste gewinnt | Nein, nach Vorrang | Nein, die spezifischste gewinnt | Nach Prioritätsnummer | Nein, nach Vorrang | Nicht angegeben | Nach Prioritätsnummer |
| Abonnierte Regelgruppen | Ja, nur Blockieren-Regeln und Listen | Ja (kostenpflichtige Funktion) | Ja | Nein, nur die Listen | Nein | Ja | Nicht angegeben | Nein |
| Importiert `.lsrules` | Regeln und Listen, auch Regeln von LuLu und OpenSnitch | Ja, auch Regeln von LuLu (kostenpflichtige Funktion) | Eigenes Format | Nein, eigenes Format | Nein, eigenes Format | Ja, und exportiert es | Nicht angegeben; Listen mit Hosts, Domains und IP-Adressen, Sigma-Regeln für Alarme | Nein, der Import ist nicht implementiert |
| Daten- oder Geschwindigkeitslimits pro App | Tägliches Datenlimit, das warnt und dann blockiert; Geschwindigkeitslimit für TCP und QUIC, anderes UDP auf Wunsch | Nein | Nicht angegeben | Nein | Nein | Eine Warnung zur täglichen Datenmenge, nichts wird blockiert | Nur Linux, pro Ziel | Nicht angegeben |
| Regeln für ein Programm und alles, was es startet | Ja | Nein | Hilfsprogramme, die sich in seinem Auftrag verbinden | Ja | Nein | Hilfsprogramme im eigenen Bundle der App und WebKit | Nicht angegeben | Nicht angegeben |
| Leitet eine App über eine gewählte Route | Schnittstelle, SOCKS5- oder HTTP-Proxy (nur TCP) oder ein anderer Server | Nein | Nicht angegeben | Nein | Nein | Nicht angegeben | Nicht angegeben | Nicht angegeben |

Kostenpflichtige Werkzeuge:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Blockiert pro App unter macOS | Ja | Ja | Ja, ganze Apps | Ja, ganze Apps, solange aktiviert (kostenpflichtige Funktion) | Ja | Nein, `pf`-Regeln gelten für den ganzen Mac |
| Eingehende Verbindungen | Ja | Ja | In der Liste angezeigt; ob sie blockiert werden, ist nicht angegeben | Nicht angegeben | Ja | Ja; das Filtern ausgehender Verbindungen ist eine kostenpflichtige Funktion |
| Hält eine neue Verbindung an und fragt | Ja; ohne Antwort nach 2 Minuten blockiert, oder wie Sie es wählen | Ja, im Modus „Ask“; eine neue Installation beginnt in „Learn“ | Nein, keine Pop-ups | Nicht angegeben; neue Apps werden blockiert oder auf Wunsch erlaubt | Ja, bei Fragen-Regeln | Nicht angegeben; kann benachrichtigen, wenn eine gewählte Verbindung durchgelassen oder blockiert wird |
| Unbekannte Verbindungen, während die App beendet ist | Erlaubt, oder blockiert, wenn Sie das wählen | Im Modus „Ask“ wie bei einer Frage ohne Antwort (anfangs erlaubt) oder wie Sie es wählen; Programme, die es nicht identifizieren kann, werden blockiert | Fragt nicht; die Blockierliste bleibt aktiv | Nicht angegeben | Erlaubt, der Filter ist aus, sobald die App beendet wird (Hilfe für Vallum 4) | Nicht angegeben |
| Regeln nach Land | Ja | Ja | Nicht angegeben | Nicht angegeben | Nicht angegeben | Ja (kostenpflichtige Funktion) |
| Temporäre Regeln | Ja | Ja | Nicht angegeben | Nicht angegeben | Ja | Nicht angegeben |
| Profile, die automatisch wechseln | Nach Netzwerk (WLAN-Name oder Subnetz und Router), Ethernet, Telefon-Hotspot, VPN-Status, Zeitplan, Datenmenge des Tages oder während Anrufen | Nach Netzwerk (Router), VPN-Server oder Fokus | Nicht angegeben | Nach Netzwerk, Telefon-Hotspot oder Zeitplan (kostenpflichtige Funktion) | Nein, stattdessen haben Regeln Bedingungen für WLAN und Schnittstelle | Nicht angegeben; gesicherte Konfigurationen mit Wechsel von Hand |
| Blockierlisten | Ja | Ja | Nicht angegeben | Nicht angegeben | Nicht angegeben; eigene Gruppen von Adressen und Namen. Das Blockieren von Werbung ist eine separate kostenpflichtige App | Abonnierte Blockierlisten (kostenpflichtige Funktion) |
| Blockierlisten folgen DNS-Aliassen (CNAME) | Ja, auf Wunsch (standardmäßig deaktiviert) | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Regeln in der Reihenfolge von oben nach unten, wie bei Netzwerk-Firewalls | Optional | Nein, die spezifischste gewinnt | Nicht angegeben | Nicht angegeben | Ja, der letzte Treffer oder der erste mit „quick“ | Ja, die Reihenfolge von `pf`; eigene Regelsätze sind eine kostenpflichtige Funktion |
| Abonnierte Regelgruppen | Ja, nur Blockieren-Regeln und Listen | Ja, Erlauben-Regeln warten auf Ihre Genehmigung | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Importiert `.lsrules` | Regeln und Listen, auch Regeln von LuLu und OpenSnitch | Ja, und exportiert es; auch Regeln von LuLu und Blockieren-Regeln von OpenSnitch und Portmaster | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Daten- oder Geschwindigkeitslimits pro App | Tägliches Datenlimit, das warnt und dann blockiert; Geschwindigkeitslimit für TCP und QUIC, anderes UDP auf Wunsch | Tägliches Datenlimit, das warnt und dann blockieren kann; Geschwindigkeitslimit für TCP (QUIC weicht auf TCP aus) | Nicht angegeben | Datenlimits, die warnen und dann blockieren, für den gesamten Datenverkehr (kostenpflichtige Funktion) | Bandbreitenlimits, in einer separaten App | Bandbreitenlimits nach Dienst oder Regel, nicht pro App |
| Regeln für ein Programm und alles, was es startet | Ja | Nicht angegeben; eine Regel kann das Hilfsprogramm nennen, über das eine Verbindung läuft | Ja, untergeordnete Prozesse einer blockierten App | Nicht angegeben | Hilfsprogramme, die sich in seinem Auftrag verbinden | Nicht angegeben |
| Leitet eine App über eine gewählte Route | Schnittstelle, SOCKS5- oder HTTP-Proxy (nur TCP) oder ein anderer Server | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |

## Sehen und untersuchen

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Weltkarte | Ein Globus oder eine flache Karte, offline, mit Wiedergabe | Ja | Ja | Nicht angegeben | Ja | Ja, nach Land der Registrierung | Ja | Ab macOS 14 angezeigt, in 0.2.4 ohne Standortbestimmung |
| Verlauf des Datenverkehrs | 12 Monate | 12 Monate | 12 Monate | Keine Diagramme; blockierte Verbindungen im Systemprotokoll | 12 Monate nach Tagen, 14 Tage im Detail | 30 Tage nach Stunden, wöchentlicher Bericht | Zeitleiste bis 60 Minuten; 24 Stunden aufbewahrt, einstellbar | Diagramm über fünf Minuten, die letzten 5.000 Verbindungen |
| Reputationsabfragen | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Nein; zeigt, wem das Netzwerk gehört | Nicht angegeben; zeigt, wem das Netzwerk gehört | VirusTotal im Browser | Nein; zeigt, wem das Netzwerk gehört, RDAP per Klick | Nein; Hinweise aus geladenen Blockierlisten | AbuseIPDB, OTX oder VirusTotal mit Ihrem Schlüssel; Bedrohungs-Feeds | Nicht angegeben |
| Bekannte Sicherheitslücken (CVE) der Programme, die sich verbinden | Python, Node.js, OpenSSL und curl auf Ihrem Mac; jedes andere Programm per Klick bei NVD und OSV | Nein | Nicht angegeben | Nein | Nein | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Warnt vor ungewöhnlichem Verhalten von Programmen | Beaconing, ungewöhnliche Uploads, Portscans, neue lauschende Ports, Schlüssel im Klartext und mehr | Nein | Nicht angegeben | Nein | Nein | Tägliche Datennutzung | Beaconing, Uploads, Portscans, Schlüssel im Klartext und mehr | Nein |
| KI-Hilfe | Erklärung und ein Urteil, Ihr Anbieter oder auf dem Gerät | Nein | Research Assistant, über den Server des Herstellers und einen externen KI-Anbieter (kostenpflichtige Funktion) | Nein | Nein | Nicht angegeben | Erklärungen zu Alarmen von einem lokalen Modell | Nicht angegeben |
| Paketaufzeichnung | Aufzeichnung und Analyse | Nein | Ein Programm, als `.pcap`, über die Befehlszeile | Nein | Nein | Export als `.pcap` | Aufzeichnung und Inspektion, letzte Pakete als `.pcap` | Nicht angegeben |
| Verschlüsseltes DNS | DoT, DoH, DoQ (siehe Grenzen) | DoH, DoT, DoQ | DoH, DoT, DoQ | Nein | DoH, über den eigenen DNS-Proxy | Nicht angegeben | DoH, über den eigenen DNS-Proxy | DoH, für Programme, die Sie auf den experimentellen Proxy einstellen |
| KI, die auf Ihrem Mac bleibt | Apple auf dem Gerät (macOS 26), Ollama, Ihr eigener Server | Nein | Nein, der Assistent nutzt den Server des Herstellers | Nein | Nein | Nicht angegeben | Ollama oder eine eigene Modelldatei | Nicht angegeben |
| Verwaltet die hosts-Datei | Versionen, zwischen denen Sie wechseln | Nein | Nicht angegeben | Nein | Nein | Nicht angegeben | Nur die eigenen Einträge zum Blockieren | Nicht angegeben |
| Aktionen für die App „Kurzbefehle“ | Ja | Nein | Nicht angegeben | Nein | Nein | Ja | Nicht angegeben | Nicht angegeben |
| Deinstallation aus der App | Ja | Ja | Ja | Ja | Ja | Entfernt den Netzwerkfilter; zur App selbst nicht angegeben | Nicht angegeben | Entfernt das Hilfsprogramm, die App über Homebrew |
| Listet die Geräte in Ihrem Netzwerk auf | Ja, mit einem Scan, den Sie starten | Nein | Nicht angegeben | Nicht angegeben | Nein | Nicht angegeben | Ja, aus der ARP-Tabelle | Nicht angegeben |
| KI-Anfrage wird vor dem Senden angezeigt | Ja, außer Sie deaktivieren es | Keine KI | Ja | Keine KI | Keine KI | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Server für KI-Apps (MCP) | Ja, standardmäßig deaktiviert; jede Änderung wartet auf Ihren Klick | Nein | Nicht angegeben | Nein | Nein | Nein | Nein; prüft die Einstellungen der MCP-Server, die Sie nutzen | Nein |
| Befehlszeile | `engfctl`, in der App | `egron`, in der App | Ja | Nur Installieren, Aktualisieren, Deinstallieren und Beenden | `freefirewall`, in der App | `argus`, in der App | `wiretap` startet den Server, alles andere über die API | Nicht angegeben |
| Kontrolliert Programme, die Pakete aufzeichnen (`/dev/bpf`) | Meldet oder blockiert sie (standardmäßig deaktiviert) | Nein | Ja, nach Regeln | Nein | Nein | Warnt | Nicht angegeben | Nicht angegeben |
| Verwaltung durch eine Organisation (MDM) | Modus, Regeln, Einstellungssperre | Nicht angegeben | Ja | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |

Kostenpflichtige Werkzeuge:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Weltkarte | Ein Globus oder eine flache Karte, offline, mit Wiedergabe | Ja, auch ein 3D-Globus | Nicht angegeben | Nicht angegeben | Keine Karte angegeben; zeigt den Standort von Adressen | Nicht angegeben |
| Verlauf des Datenverkehrs | 12 Monate | Diagramme bis 1 Jahr, Stundensummen ohne Begrenzung; einzelne Verbindungen bis 30 Tage | Nicht angegeben; zeigt Verbindungen in Echtzeit | Berichte nach Sitzung, Tag, Woche und Monat, pro App (kostenpflichtige Funktion) | Nicht angegeben; zeigt aktuelle Verbindungen | `pf`-Log in einer Datenbank; ausgehende Verbindungen sind eine kostenpflichtige Funktion |
| Reputationsabfragen | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Bekannte Sicherheitslücken (CVE) der Programme, die sich verbinden | Python, Node.js, OpenSSL und curl auf Ihrem Mac; jedes andere Programm per Klick bei NVD und OSV | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Warnt vor ungewöhnlichem Verhalten von Programmen | Beaconing, ungewöhnliche Uploads, Portscans, neue lauschende Ports, Schlüssel im Klartext und mehr | Ungewöhnliche Datennutzung, neue Länder, neue Tracker | Nicht angegeben | Nicht angegeben | Nicht angegeben | Neue lauschende Ports |
| KI-Hilfe | Erklärung und ein Urteil, Ihr Anbieter oder auf dem Gerät | Erklärung und ein Assistent, Ihr Anbieter, auf dem Gerät oder ein Coding-Agent | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Paketaufzeichnung | Aufzeichnung und Analyse | Bereitet einen Terminal-Befehl für einen Host vor, nicht pro App | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Verschlüsseltes DNS | DoT, DoH, DoQ (siehe Grenzen) | DoH und DoT über macOS; DoQ nur über den eigenen Proxy, der in 2.0.2 unter macOS 27 nicht funktioniert | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| KI, die auf Ihrem Mac bleibt | Apple auf dem Gerät (macOS 26), Ollama, Ihr eigener Server | Apple auf dem Gerät, ein lokaler Server | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Verwaltet die hosts-Datei | Versionen, zwischen denen Sie wechseln | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Bei der Einführung in 2.0.1 als experimentell gekennzeichnet |
| Aktionen für die App „Kurzbefehle“ | Ja | Ja | Nicht angegeben | Ja, auch AppleScript | Nicht angegeben | Nicht angegeben |
| Deinstallation aus der App | Ja | Ja | Nein, in den Papierkorb legen | Nicht angegeben; laut Support-Seite in den Papierkorb legen | Nein, in den Papierkorb legen | Nicht angegeben |
| Listet die Geräte in Ihrem Netzwerk auf | Ja, mit einem Scan, den Sie starten | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| KI-Anfrage wird vor dem Senden angezeigt | Ja, außer Sie deaktivieren es | Ja | Keine KI angegeben | Keine KI angegeben | Keine KI angegeben | Keine KI angegeben |
| Server für KI-Apps (MCP) | Ja, standardmäßig deaktiviert; jede Änderung wartet auf Ihren Klick | Ja; Regeländerungen warten auf Ihre Genehmigung | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Befehlszeile | `engfctl`, in der App | `outboundctl`, in der App | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Kontrolliert Programme, die Pakete aufzeichnen (`/dev/bpf`) | Meldet oder blockiert sie (standardmäßig deaktiviert) | Nein | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |
| Verwaltung durch eine Organisation (MDM) | Modus, Regeln, Einstellungssperre | Ja, auch ein signierter Regel-Feed | Nicht angegeben | Nicht angegeben | Nicht angegeben | Nicht angegeben |

## Funktionen, die eNGF nicht hat

| Produkt | Beschriebene Funktionen, die eNGF fehlen |
|---|---|
| Little Snitch | Erlauben-Regeln in abonnierten Regelgruppen (eNGF übernimmt nur Blockieren-Regeln und Listen); getrennte Regelsätze für alle, die den Mac benutzen (eine eNGF-Regel kann auf einen Account beschränkt werden) |
| LuLu | Schutz davor, dass andere Programme es stoppen (auf Wunsch, macOS 27); eine Erlauben-Liste aus einer Datei oder von einer Adresse, die Vorrang vor Regeln hat; Oberfläche in 13 Sprachen; macOS 10.15 bis 14 |
| Egron | Ein „Lockdown“, der auch Erlauben-Regeln und das lokale Netzwerk stoppt (die Vollsperre von eNGF behält beides bei); Erlauben-Regeln in abonnierten Regelgruppen und Export von Regeln als `.lsrules` (beides kostenpflichtige Funktionen); Oberfläche in 12 Sprachen; Apple Karten als Karte |
| FreeFirewall | Blockieren mit `pf`, außerhalb des App-Filters; Oberfläche auf Russisch; macOS 13 und 14 |
| Argus | Stufen zum Blockieren von Werbung nur für Browser (eNGF bietet Werbelisten in drei Stärken für den ganzen Mac); Prüfen einer Seite: Argus lädt die Seite erneut und listet jeden Server auf und was ihn blockiert hat; Widerrufen jeder Änderung in einem Schritt (eNGF widerruft Änderungen an Regeln und Gruppen, den Rest über den Konfigurationsverlauf); Erlauben-Regeln in abonnierten Regelgruppen; Export von Regeln als `.lsrules`; Steuerelemente für das Kontrollzentrum |
| Wiretap | Windows und Linux; Melden von Programmen, die Schlüssel besitzen und zu einem KI-Anbieter hochladen; einmaliges Ausführen eines Programms ganz ohne Netzwerk; eine HTTP-Programmierschnittstelle (eNGF hat `engfctl` mit JSON-Ausgabe); Sammeln von Ereignissen mehrerer Computer; Oberfläche in 9 Sprachen |
| PureFence | Blockieren mit `pf`, außerhalb des App-Filters; macOS 13 und 14 |
| Outbound | Ein signierter Regel-Feed; Erlauben-Regeln in abonnierten Regelgruppen, die auf Genehmigung warten; Export von Regeln als `.lsrules`; Import von Portmaster-Regeln; Fokusfilter; Regeln und Apps in Spotlight; die von Entwicklungsteams dokumentierten Telemetrie-Einstellungen, fertig zum Kopieren; Oberfläche auf Japanisch; macOS 14 |
| Radio Silence | macOS 10.15 bis 14 |
| TripMode | AppleScript; ein privater Modus, der keine Domains mehr aufzeichnet; macOS 11 bis 14 |
| Vallum | Der WLAN-Name als Bedingung einer einzelnen Regel (in eNGF wechselt ein Profil danach und aktiviert Regelgruppen); macOS 14.6 |
| Murus | NAT und Portweiterleitung, Port Knocking und Blockieren von Passwortraten (kostenpflichtige Funktionen); Bandbreitenlimits nach Dienst; macOS 14.6 |

## Funktionen, die eNGF auszeichnen

- Direkt in einer Verbindungsfrage können Sie die Adresse bei den von Ihnen eingerichteten Diensten prüfen, Ihr eigenes KI-Modell um ein Urteil bitten und antworten.
- Versionen der hosts-Datei, in der App gewechselt.
- Die Geräte in Ihren Netzwerken, mit Hersteller, Typ und System, neben den Verbindungen zu ihnen.
- Der beobachtete Austausch von KI-Modellen, die auf diesem Mac laufen, und der von ihnen gestarteten Programme mit dem Internet und dem lokalen Netzwerk, mit einem Schalter, der eine gewöhnliche Blockieren-Regel erstellt.
- Bekannte Sicherheitslücken der Programme, die sich verbinden oder lauschen, neben Regeln, die ein solches Programm auf die ihm bekannten Server beschränken.
- Berichte über neue Apps nach 1, 3 oder 7 Tagen, mit Regeln aus Ihren Entscheidungen.
- Programme, die Passwörter und Schlüssel lesen oder viele Dateien verschlüsseln, werden gemeldet und, wenn Sie wollen, gestoppt (standardmäßig deaktiviert, benötigt Festplattenvollzugriff).
- Aufzeichnung, Paketanalyse und Regeln in derselben App wie die Firewall.
- Reputationsprüfungen bei Diensten mit kostenlosem Zugang, neben KI-Erklärungen.
- Nichts wird nachgeschlagen, bis Sie es einrichten oder klicken; nur die tägliche Suche nach Updates ist von Anfang an aktiviert. Kein Account, keine Analysedaten, kein Server des Herstellers.

## Aktuelle Grenzen von eNGF

- Die Oberfläche ist in sechs Sprachen übersetzt, aber noch wurde nicht alles von Menschen mit der jeweiligen Muttersprache gelesen. `engfctl`, Exporte und Logs sind auf Englisch.
- Nicht auf einem Mac mit Intel-Prozessor getestet, obwohl die App dafür gebaut ist.
- eNGF ist für jede Nutzung kostenlos, zwei der Dienste, die es fragen kann, sind es nicht: VirusTotal erlaubt seine kostenlose API nicht in kommerziellen Produkten oder in Geschäftsabläufen, die keine neuen Dateien beitragen, und Shodan verkauft die kommerzielle Nutzung von InternetDB.
- Ein Programm, das seine Hälfte einer DNS-Anfrage über TCP vorzeitig schließt, erhält bei aktiviertem DNS-Schutz keine Antwort (eine Grenze von macOS).
- Geschwindigkeitslimits gelten für TCP und QUIC. Anderes UDP, etwa Anrufe und Spiele, wird nur gebremst, wenn Sie das wählen.
- Ein tägliches Datenlimit zählt nur, während die App läuft; eine bereits gesetzte Blockierung gilt auch ohne sie.
- Blockierlisten folgen DNS-Aliassen nur bei Anfragen, die eNGF sieht. DNS over HTTPS innerhalb eines Browsers wird nicht gesehen.
- Werden unbekannte Verbindungen blockiert, während eNGF beendet ist, bleiben Programme ohne Regel offline, bis es geöffnet wird.
- Die verschlüsselte Synchronisierung von Regeln benötigt macOS 26.

Die Vergleichsseiten von Outbound hat das eigene Entwicklungsteam geschrieben; die Angaben zu den anderen Werkzeugen oben stammen von den Seiten ihrer Hersteller.

Einen Fehler gefunden? Korrigieren Sie die Zeile und verlinken Sie die Seite, auf der es steht.
