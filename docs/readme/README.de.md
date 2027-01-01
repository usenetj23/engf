<p align="center">
  <img src="../../Resources/AppIcon.svg" width="112" height="112" alt="eNGF-Logo">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall für macOS.</strong><br>
  Regeln, Schutz vor Eindringlingen, Routing, DNS und Vorfälle, für den Mac, auf dem sie läuft.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Laden</a> |
  <a href="../FEATURES.md">Alle Funktionen</a> |
  <a href="COMPARISON.de.md">Vergleich</a> |
  <a href="../PRIVACY.md">Datenschutz</a>
</p>

<p align="center">
  <a href="../../README.md">English</a> |
  Deutsch |
  <a href="README.es.md">Español</a> |
  <a href="README.fr.md">Français</a> |
  <a href="README.it.md">Italiano</a> |
  <a href="README.pl.md">Polski</a> |
  <a href="README.zh-Hans.md">简体中文</a>
</p>

<p align="center">Dies ist eine Übersetzung. Maßgeblich ist die <a href="../../README.md">englische Fassung</a>.</p>

<p align="center">
  <img src="../images/0.6.0/tour.webp" alt="Rundgang durch eNGF: Regeln, Angriffserkennung, Vorfälle, bekannte Schwachstellen, der CIS-Benchmark, Routing, das Netzwerk, der Globus und Dateien mit Schlüsseln"><br>
  <a href="../images/0.6.0/tour.mp4?raw=true">Film laden</a> (MP4)
</p>

Die meisten Firewalls für den Mac beantworten eine Frage: Darf diese App eine Verbindung herstellen? eNGF arbeitet wie eine Netzwerk-Firewall, aber für einen einzelnen Mac. Es wendet Regeln auf ausgehende und eingehende Verbindungen an, sucht nach Anzeichen für Eindringlinge und kann sie blockieren, steuert Routen und DNS und fasst seine Funde zu Vorfällen zusammen. Es sieht auch, was ein Gerät im Netzwerk nicht sehen kann: welches Programm hinter einer Verbindung steht, was es gestartet hat und, wenn Sie das einschalten, welche Dateien mit Passwörtern und Schlüsseln es gelesen hat.

Für macOS 15 oder neuer. Die Fenster sind nativ (SwiftUI und AppKit), der Kern ist in Rust geschrieben.

- **Kostenlos, mit allen Funktionen.** Kein Account, keine Analysedaten, kein eNGF-Server. Spenden sind willkommen.
- **Ein System, nicht nur ein Filter**: IDS und IPS mit Regeln im Stil von Suricata und Snort, Erkennungen, Vorfälle mit Techniken aus MITRE ATT&CK, bekannte Schwachstellen (CVE) pro App, eine Prüfung dieses Mac nach dem CIS-Benchmark, Routing mit Kill-Switch, DNS-Schutz, Syslog und verwaltete Einstellungen.
- **Regeln so genau, wie Sie sie brauchen**: Programm, Entwicklungsteam, Skript, Host, Land, Port, Netzwerk, VPN oder Zeit.
- **Sieht mehr als Adressen**: wer ein Programm gestartet hat, welche Regel entschieden hat und warum, Protokolle, Tracker, Beaconing und Scans.
- **In Ihrer Sprache**: Englisch, Chinesisch (vereinfacht), Französisch, Deutsch, Italienisch, Polnisch und Spanisch, in jedem Fenster, jeder Frage und jedem Bericht.
- **Standardmäßig offline**: Karte, Länder und Tracker sind in der App enthalten. Nachschlagen bei Diensten und KI sind deaktiviert, bis Sie sie einrichten.
- **Klare Grenzen**: eNGF schützt den Mac, auf dem es läuft, nicht das ganze Netzwerk, und entschlüsselt kein TLS. Viele der tieferen Schutzfunktionen sind deaktiviert, bis Sie sie einschalten.

**Version 0.6.1 ist eine Testversion.** Sie ist täglich im Einsatz, rechnen Sie aber mit Ecken und Kanten. Die stabile Version ist als 1.0 geplant.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/language-de-dark.webp">
  <img src="../images/0.6.0/language-de-light.webp" alt="Netzwerkmonitor: aktuelle Verbindungen nach App, darüber das Diagramm und daneben die Regel, die über die ausgewählte Verbindung entschieden hat">
</picture>

## Die Karte ist ein Globus

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-dark.webp">
  <img src="../images/0.6.0/map-light.webp" alt="Die Karte als Globus mit ausgewählten Verbindungen in die Vereinigten Staaten, darunter eine Zeitleiste und daneben die Länder">
</picture>

Von eNGF selbst gezeichnet, ohne einen Kartendienst dahinter. Drehen Sie den Globus, zoomen Sie bis zu einer Stadt oder rollen Sie ihn zu einer flachen Karte aus. Linien sind so dick wie die Datenmenge, die sie übertragen haben, und auf den gerade genutzten läuft Licht entlang. **Wiedergeben** spielt die letzten Stunden oder Tage noch einmal ab, und jedes Land lässt sich einzeln verfolgen oder blockieren.

<details>
<summary>Die flache Karte</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/map-flat-dark.webp">
  <img src="../images/0.6.0/map-flat-light.webp" alt="Dieselben Verbindungen auf einer flachen Weltkarte">
</picture>

</details>

## Ein Graph, der zeigt, wer mit wem spricht

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-all-dark.webp">
  <img src="../images/0.6.0/traffic-graph-all-light.webp" alt="Netzwerkgraph mit diesem Mac in der Mitte, den Geräten des lokalen Netzwerks auf der einen Seite und den Apps mit ihren Servern auf der anderen">
</picture>

Ihr lokales Netzwerk auf der einen Seite, das Internet auf der anderen, oder jedes für sich. Gruppieren Sie nach App, Land, Netzwerk oder Art des Datenverkehrs, öffnen Sie eine Gruppe mit einem Klick und erstellen Sie aus jedem Punkt eine Regel.

<details>
<summary>Das lokale Netzwerk rund um seinen Router</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="../images/0.6.0/traffic-graph-lan-light.webp" alt="Netzwerkgraph des lokalen Netzwerks: Computer, Telefone, Fernseher, Smart Home, Drucker und Speicher rund um den Router">
</picture>

</details>

## Datenverkehr, und was daran ungewöhnlich war

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/traffic-dark.webp">
  <img src="../images/0.6.0/traffic-light.webp" alt="Datenverkehr mit der aktuellen Geschwindigkeit, Summen im Vergleich zum Vortag, einem Diagramm mit nummerierten Spitzen und dem Fluss von Apps zu Websites">
</picture>

Die aktuelle Geschwindigkeit im Vergleich zur Spitze, Summen im Vergleich zum vorherigen Zeitraum, die größten Spitzen mit den Programmen, die sie verursacht haben, und der Fluss vom Programm über das Land zur Website. Bis zu 12 Monate Verlauf.

## Fragt, wenn keine Regel zutrifft

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/alert-dark.webp">
  <img src="../images/0.6.0/alert-light.webp" width="420" alt="Eine Verbindungsfrage, ob sich Code mit GitHub verbinden darf, mit einem aus den Regeln gelernten Vorschlag">
</picture>

Die Verbindung wartet auf Ihre Antwort: einmal, für eine Weile oder für immer. Die Frage zeigt das Programm und seine Signatur, den Server, sein Netzwerk und Land und was Ihre eigenen Regeln nahelegen. Ein Klick fragt AbuseIPDB, VirusTotal und andere oder Ihr eigenes KI-Modell, auf Wunsch auf Ihrem Mac.

## Regeln

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/rules-dark.webp">
  <img src="../images/0.6.0/rules-light.webp" alt="Regeln nach App mit Treffern und Datenverkehr und der Inspektor einer Regel">
</picture>

Die spezifischste Regel gewinnt, oder es gilt die Reihenfolge von oben nach unten wie bei Netzwerk-Firewalls. **Auswirkung anzeigen** zeigt vor dem Sichern, was eine Regel ändern würde, und riskante Änderungen werden zurückgenommen, wenn Sie sie nicht behalten. Dazu VPN-Kill-Switches, Profile, die nach Netzwerk wechseln, Blockierlisten, die DNS-Aliassen folgen können, Routing über eine Schnittstelle oder einen Proxy und Import aus Little Snitch, LuLu und OpenSnitch. Regeln gelten weiter, während die App beendet ist, und Sie wählen, ob unbekannte Verbindungen dann erlaubt oder blockiert werden.

## Bekannte Sicherheitslücken in Ihren Programmen

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/flaws-dark.webp">
  <img src="../images/0.6.0/flaws-light.webp" alt="Netzwerkmonitor mit der Anzahl bekannter Sicherheitslücken neben Python und seiner Version, seinem Support und seinen Sicherheitslücken in den Details">
</picture>

Die Version eines Programms, das sich verbindet oder lauscht, wie lange es unterstützt wird und seine bekannten Sicherheitslücken, die schwersten zuerst. Python, Node.js, OpenSSL und curl werden auf Ihrem Mac mit öffentlichen Listen verglichen. Für jedes andere Programm fragt **Online prüfen** bei NVD und OSV nach, nur wenn Sie darauf klicken. Die Listen sind deaktiviert, bis Sie sie aktivieren.

## Erkennungen

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/detections-dark.webp">
  <img src="../images/0.6.0/detections-light.webp" alt="Erkennungen mit ihrer Priorität und dem, was jede blockieren darf, und die Befunde der ausgewählten">
</picture>

Mehr als 40 Erkennungen, von Beaconing und DNS-Tunneln bis zu ungewöhnlichen Uploads, neuen lauschenden Ports, im Klartext gesendeten API-Schlüsseln und Industrieprotokollen, mit ATT&CK-Techniken gekennzeichnet und zu Vorfällen zusammengefasst. Jede kann benachrichtigen, blockieren oder an Syslog melden. Regeln im Stil von Suricata und Snort laufen auf aktuellen Verbindungen (eine Teilmenge). Nichts wird entschlüsselt.

## KI-Apps können fragen, Sie entscheiden

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/ai-question-dark.webp">
  <img src="../images/0.6.1/ai-question-light.webp" width="420" alt="eNGF fragt, ob eine von einer KI-App vorgeschlagene Änderung vorgenommen werden darf">
</picture>

Mit dem MCP-Server in `engfctl` können Claude Desktop, Claude Code und andere KI-Apps Status, Regeln, Log und Befunde lesen und Änderungen vorschlagen. Jede Änderung wartet auf Ihren Klick in eNGF. Der Server öffnet keinen Port und ist standardmäßig deaktiviert ([Einrichtung](../MCP.md)).

Auch die KI auf Ihrem Mac wird beobachtet: **Lokale Modelle** zeigt, was Ollama, LM Studio und andere sowie die von ihnen gestarteten Programme ins Internet gesendet haben, und blockiert es mit einem Schalter. eNGF nennt außerdem die MCP-Server, die Ihre Werkzeuge nutzen, und was an deren Einstellungen riskant ist.

## Menüleiste

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/menu-bar-panel-dark.webp">
  <img src="../images/0.6.0/menu-bar-panel-light.webp" alt="Das Menüleisten-Panel: die Standardanordnung, eine mit ausgewählten Bereichen und Widgets und der Widget-Editor">
</picture>

Ein Panel, das Sie selbst anordnen, und ein Menüleistenobjekt, das Geschwindigkeit, ein Diagramm, einen Pegel oder nur ein Symbol zeigt. [Alle Varianten](../FEATURES.md#menu-bar).

## Weitere Fenster

<details>
<summary>Logs</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/logs-dark.webp">
  <img src="../images/0.6.0/logs-light.webp" alt="Das Fenster „Logs“ mit den neuesten Verbindungen und der Regel, die jeweils entschieden hat">
</picture>

</details>

<details>
<summary>Konfigurationsübersicht</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/configuration-overview-dark.webp">
  <img src="../images/0.6.0/configuration-overview-light.webp" alt="Konfigurationsübersicht mit Filterung, Erkennung, DNS und Steuerung des Datenverkehrs">
</picture>

</details>

<details>
<summary>Profile</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/profiles-dark.webp">
  <img src="../images/0.6.0/profiles-light.webp" alt="Das Profil „Zuhause“ mit seinem Verhalten und dem automatischen Wechsel">
</picture>

</details>

<details>
<summary>Einstellungen: Allgemein, Schutz und Alerts</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-general-dark.webp">
  <img src="../images/0.6.1/settings-general-light.webp" width="620" alt="Einstellungen, Allgemein, mit den Optionen für die Menüleiste">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.1/settings-protection-dark.webp">
  <img src="../images/0.6.1/settings-protection-light.webp" width="620" alt="Einstellungen, Schutz">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/0.6.0/settings-alerts-dark.webp">
  <img src="../images/0.6.0/settings-alerts-light.webp" width="620" alt="Einstellungen, Alerts">
</picture>

</details>

Die Fenster zeigen die Daten eines echten Mac, reduziert auf bekannte Programme und Server. Die Geräte des lokalen Netzwerks und der Datenverkehr in der Menüleiste sind erfunden. Die Bilder folgen Ihrem hellen oder dunklen Erscheinungsbild.

Außerdem in der App: DNS-Schutz mit DoT, DoH und DoQ, Paketaufzeichnungen, Profile für die hosts-Datei, LAN-Geräte, Netzwerkwerkzeuge, PDF-Berichte, Schreibtisch-Widgets, verschlüsselte Synchronisierung zwischen Macs und die Befehlszeile `engfctl`. Siehe [alle Funktionen](../FEATURES.md).

## Schnell

Regelauswertung, Zählung des Datenverkehrs, Suche, Blockierlisten, Detektoren und Parser sind in Rust geschrieben, ohne Crates von Dritten.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Entscheidung über eine Verbindung, 1.600 Regeln | 47 µs | 3 µs |
| Laden von 572.000 Einträgen einer Blockierliste | 1,9 s | 0,3 s |
| Netzwerkmonitor, eine Woche mit viel Datenverkehr geöffnet | 16 % eines CPU-Kerns | 2,5 % |
| Öffnen einer Aufzeichnung mit 50 MB | 1,1 s | 0,06 s |

Während der Entwicklung auf einem Mac gemessen.

## eNGF im Vergleich

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Quellcode | AGPL-3.0-or-later | Kommerziell | GPL-3.0 | AGPL-3.0-or-later |
| Preis | Kostenlos, Spenden | Kostenpflichtig | Kostenlos | Kostenlos, einige Funktionen gegen einmalige Zahlung |
| Eingehende Verbindungen | Ja | Ja | Nein | Ja |
| Regeln nach Land | Ja | Nein | Nein | Ja |
| Reputationsabfragen und KI-Urteil in der Verbindungsfrage | Ja | KI über den Hersteller (kostenpflichtige Funktion) | VirusTotal im Browser | Nein |
| KI auf dem eigenen Mac | Ja | Nein | Nein | Nein |
| Regelreihenfolge von oben nach unten | Optional | Nein | Nein | Nein |
| Verschlüsseltes DNS | DoT, DoH, DoQ | DoT, DoH, DoQ | Nein | DoT, DoH, DoQ |
| Verwaltet die hosts-Datei | Ja | Nicht angegeben | Nein | Nein |
| Abonnierte Regelgruppen | Blockieren-Regeln und Listen | Ja | Nein | Ja (kostenpflichtige Funktion) |
| Bekannte Sicherheitslücken (CVE) von Programmen | Ja | Nicht angegeben | Nein | Nein |
| Unbekannte Verbindungen, während die App beendet ist | Erlaubt, oder blockiert, wenn Sie das wählen | Während eines macOS-Updates blockiert; sonst nicht angegeben | Erlaubt | Erlaubt, oder blockiert, wenn Sie das wählen |
| Blockierlisten folgen DNS-Aliassen | Ja (standardmäßig deaktiviert) | Nicht angegeben | Nein | Nein |
| Server für KI-Apps (MCP) | Ja (standardmäßig deaktiviert) | Nicht angegeben | Nein | Nein |

Nach den eigenen Seiten und dem offenen Quellcode der einzelnen Projekte im Dezember 2026, nicht nach Tests. Der [vollständige Vergleich](COMPARISON.de.md) umfasst zwölf Werkzeuge und führt auf, was eNGF nicht hat.

## Installation

eNGF läuft unter macOS 15 oder neuer, auf Macs mit Apple-Chips und mit Intel-Prozessor, mit demselben Download. **Intel: gebaut, aber nicht auf einem echten Mac getestet.** Wenn Sie einen solchen Mac nutzen, [melden](https://github.com/usenetj23/engf/issues) Sie uns, was funktioniert und was nicht.

1. Laden Sie das Image aus der [neuesten Version](https://github.com/usenetj23/engf/releases/latest) und bewegen Sie **eNGF** in den Ordner **Programme**. macOS führt den Filter nur von dort aus.
2. Öffnen Sie die App und erlauben Sie die Erweiterung unter **Systemeinstellungen › Allgemein › Anmeldeobjekte & Erweiterungen › Netzwerkerweiterungen**, danach den Inhaltsfilter.

Bis dahin überwacht eNGF nur und kann nicht blockieren. Die App aktualisiert sich selbst. Zum Entfernen wählen Sie **eNGF deinstallieren …** im Menü „eNGF“ ([von Hand](../../UNINSTALL.md)).

Um eNGF selbst zu bauen, brauchen Sie Xcode, Rust und ein Apple-Entwicklungsteam mit der Berechtigung „Network Extension“: siehe [CONTRIBUTING.md](../../CONTRIBUTING.md).

### Download überprüfen

```bash
gh release verify-asset v0.6.1 eNGF-0.6.1.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

Die Prüfsumme steht bei der Version. Ein offizieller Build meldet `source=Notarized Developer ID` und `TeamIdentifier=2A2899WYBX`.

## Datenschutz

Regeln, Verlauf und Einstellungen bleiben auf Ihrem Mac. eNGF sucht einmal am Tag nach eigenen Updates, was Sie deaktivieren können, und verbindet sich sonst nur für das, was Sie aktivieren oder starten. [docs/PRIVACY.md](../PRIVACY.md) führt jede mögliche Verbindung auf und was die jeweilige Gegenstelle erhält.

## Unterstützen und mitwirken

eNGF ist kostenlos, und jede Funktion arbeitet ohne Bezahlung. Wenn Sie das Projekt unterstützen möchten: [GitHub Sponsors](https://github.com/sponsors/usenetj23).

Siehe [CONTRIBUTING.md](../../CONTRIBUTING.md) und den [Verhaltenskodex](../../CODE_OF_CONDUCT.md). Melden Sie Sicherheitsprobleme vertraulich, wie in [SECURITY.md](../../SECURITY.md) beschrieben. [docs/RULES.md](../RULES.md) erklärt, wie Regeln ausgewertet werden.

## Danksagung und Lizenz

eNGF ist aus [Egron](https://github.com/Azzurriii/egron) entstanden und verwendet Detektoren, die nach [Wiretap](https://github.com/aixisstudio/Wiretap) neu geschrieben wurden. IP-Standorte und Netzwerke von [DB-IP](https://db-ip.com) (CC BY 4.0). Das Aussehen des Globus ist von [Orbite](https://github.com/MatisMLDR/Orbite) inspiriert. [NOTICE.md](../../NOTICE.md) nennt allen Code und alle Daten von anderen.

[GNU Affero General Public License v3.0 oder neuer](../../LICENSE). Zu Name und Symbol siehe [TRADEMARKS.md](../../TRADEMARKS.md).
