<p align="center">
  <img src="Resources/AppIcon.svg" width="112" height="112" alt="eNGF logo">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall for macOS.</strong><br>
  Policy, intrusion prevention, routing, DNS and incidents, for the Mac it runs on.
</p>

<p align="center">
  <a href="https://github.com/usenetj23/engf/releases/latest">Download</a> |
  <a href="docs/FEATURES.md">All features</a> |
  <a href="docs/COMPARISON.md">Comparison</a> |
  <a href="docs/PRIVACY.md">Privacy</a>
</p>

<p align="center">
  English |
  <a href="docs/readme/README.de.md">Deutsch</a> |
  <a href="docs/readme/README.es.md">Español</a> |
  <a href="docs/readme/README.fr.md">Français</a> |
  <a href="docs/readme/README.it.md">Italiano</a> |
  <a href="docs/readme/README.pl.md">Polski</a> |
  <a href="docs/readme/README.zh-Hans.md">简体中文</a>
</p>

<p align="center">
  <img src="docs/images/0.6.0/tour.webp" alt="A tour of eNGF: rules, intrusion detection, incidents, known flaws, the CIS benchmark, routing, the network, the globe and files with keys"><br>
  <a href="docs/images/0.6.0/tour.mp4?raw=true">Download the film</a> (MP4)
</p>

Most Mac firewalls answer one question: may this app connect? eNGF works like a network firewall, for a single Mac. It applies rules to outgoing and incoming connections, looks for signs of intrusion and can block them, controls routes and DNS, and joins its findings into incidents. It also sees what a device on the network cannot: which program is behind a connection, what started it and, if you turn it on, which files with passwords and keys it read.

For macOS 15 or later. The windows are native (SwiftUI and AppKit), the core is written in Rust.

- **Free, every feature.** No account, no analytics, no eNGF server. Donations are welcome.
- **One system, not one filter**: IDS and IPS with Suricata and Snort style rules, detections, incidents with MITRE ATT&CK techniques, known flaws (CVE) per application, a check of this Mac against the CIS benchmark, routing with kill switches, DNS protection, syslog and managed settings.
- **Rules as precise as you need**: program, developer, script, host, country, port, network, VPN or time.
- **Sees more than addresses**: who started a program, which rule decided and why, protocols, trackers, beaconing and scans.
- **In your language**: English, Chinese (Simplified), French, German, Italian, Polish and Spanish, in every window, alert and report.
- **Offline by default**: the map, countries and trackers are in the app. Lookups and AI are off until you set them up.
- **Clear limits**: it protects the Mac it runs on, not the whole network, and does not decrypt TLS. Many of the deeper protections are off until you turn them on.

**Version 0.6.0 is a test release.** It is in daily use, but expect rough edges. The stable release is planned as 1.0.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/network-monitor-dark.webp">
  <img src="docs/images/0.6.0/network-monitor-light.webp" alt="Network Monitor: live connections by application, with the chart above and the rule that decided the selected one beside them">
</picture>

## The Map is a globe

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/map-dark.webp">
  <img src="docs/images/0.6.0/map-light.webp" alt="The Map as a globe with the connections to the United States selected, a timeline below it and the countries beside it">
</picture>

Drawn by eNGF itself, with no map service behind it. Turn it, zoom down to a city, or unroll it into a flat map. Lines are as thick as the data they carried, and light runs along those in use now. **Replay** plays the last hours or days back, and any country can be followed alone or blocked.

<details>
<summary>The flat map</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/map-flat-dark.webp">
  <img src="docs/images/0.6.0/map-flat-light.webp" alt="The same connections on a flat world map">
</picture>

</details>

## A graph of who talks to whom

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/traffic-graph-all-dark.webp">
  <img src="docs/images/0.6.0/traffic-graph-all-light.webp" alt="Traffic graph with this Mac in the middle, the devices of the local network on one side and applications with their servers on the other">
</picture>

Your local network on one side, the internet on the other, or each alone. Group by application, country, network or kind of traffic, open a group with a click, and make a rule from any point.

<details>
<summary>The local network around its router</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/traffic-graph-lan-dark.webp">
  <img src="docs/images/0.6.0/traffic-graph-lan-light.webp" alt="Traffic graph of the local network: computers, phones, TV, smart home, printers and storage around the router">
</picture>

</details>

## Traffic, and what was unusual

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/traffic-dark.webp">
  <img src="docs/images/0.6.0/traffic-light.webp" alt="Traffic with the current speed, totals against the day before, a chart with numbered spikes and the flow from applications to sites">
</picture>

Speed now against the peak, totals against the period before, the largest spikes with the programs that caused them, and the flow from program through country to site. Up to 12 months of history.

## Asks when no rule fits

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/alert-dark.webp">
  <img src="docs/images/0.6.0/alert-light.webp" width="420" alt="An alert asking whether Code may connect to GitHub, with a suggestion learned from the rules">
</picture>

The connection waits for your answer: once, for a while or for good. The alert shows the program and its signature, the server, its network and country, and what your own rules suggest. One click asks AbuseIPDB, VirusTotal and others, or your own AI model, on your Mac if you like.

## Rules

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/rules-dark.webp">
  <img src="docs/images/0.6.0/rules-light.webp" alt="Rules by application with matches and traffic, and the inspector of one rule">
</picture>

The most specific rule wins, or top to bottom as on network firewalls. **Preview Impact** shows what a rule would change before you save it, and risky changes are put back unless you keep them. Kill switches for VPNs, profiles that switch by network, blocklists that can follow DNS aliases, routing through an interface or proxy, and import from Little Snitch, LuLu and OpenSnitch. Rules keep applying while the app is closed, and you choose whether unknown connections are then allowed or blocked.

## Known flaws in your programs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/flaws-dark.webp">
  <img src="docs/images/0.6.0/flaws-light.webp" alt="Network Monitor with the number of known flaws beside Python, and its version, support and flaws in the details">
</picture>

The version of a program that connects or listens, how long it is supported, and its known flaws, the worst first. Python, Node.js, OpenSSL and curl are compared on your Mac with public lists; for any other program, **Check Online** asks NVD and OSV, only when you click it. Lists are off until you turn them on.

## Detections

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/detections-dark.webp">
  <img src="docs/images/0.6.0/detections-light.webp" alt="Detections with their priority and what each may block, and the findings of the selected one">
</picture>

More than 40 detections, from beaconing and DNS tunnels to unusual uploads, new listening ports, API keys sent in clear text and industrial protocols, tagged with ATT&CK techniques and joined into incidents. Each can notify, block or go to syslog. Suricata and Snort style rules run on live connections (a subset). Nothing is decrypted.

## AI apps can ask, you decide

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/ai-question-dark.webp">
  <img src="docs/images/0.6.0/ai-question-light.webp" width="420" alt="eNGF asking whether a change proposed by an AI app may be made">
</picture>

With the MCP server in `engfctl`, Claude Desktop, Claude Code and other AI apps can read the status, rules, log and findings, and propose changes. Every change waits for your click in eNGF. It opens no port and is off by default ([setup](docs/MCP.md)).

The AI on your Mac is watched as well: **Local Models** shows what Ollama, LM Studio and others, and the programs they started, sent to the internet, and blocks it with one switch. eNGF also names the MCP servers your tools use and what is risky in their settings.

## Menu bar

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/menu-bar-panel-dark.webp">
  <img src="docs/images/0.6.0/menu-bar-panel-light.webp" alt="The menu bar panel: the standard layout, one with chosen sections and widgets, and the widget editor">
</picture>

A panel you arrange yourself, and an item that shows speed, a graph, a meter or only an icon. [All its looks](docs/FEATURES.md#menu-bar).

## More windows

<details>
<summary>Logs</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/logs-dark.webp">
  <img src="docs/images/0.6.0/logs-light.webp" alt="The Logs window with the newest connections and the rule that decided each">
</picture>

</details>

<details>
<summary>Configuration Overview</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/configuration-overview-dark.webp">
  <img src="docs/images/0.6.0/configuration-overview-light.webp" alt="Configuration Overview with filtering, detection, DNS and traffic control">
</picture>

</details>

<details>
<summary>Profiles</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/profiles-dark.webp">
  <img src="docs/images/0.6.0/profiles-light.webp" alt="The Home profile with its behavior and automatic switching">
</picture>

</details>

<details>
<summary>Settings: General, Protection and Alerts</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/settings-general-dark.webp">
  <img src="docs/images/0.6.0/settings-general-light.webp" width="620" alt="Settings, General, with the menu bar options">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/settings-protection-dark.webp">
  <img src="docs/images/0.6.0/settings-protection-light.webp" width="620" alt="Settings, Protection">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.6.0/settings-alerts-dark.webp">
  <img src="docs/images/0.6.0/settings-alerts-light.webp" width="620" alt="Settings, Alerts">
</picture>

</details>

The windows show the data of a real Mac cut down to well known programs and servers. The devices of the local network and the menu bar traffic are invented. The pictures follow your light or dark appearance.

Also in the app: DNS protection with DoT, DoH and DoQ, packet captures, hosts file profiles, LAN devices, network tools, PDF reports, desktop widgets, encrypted sync between Macs and the `engfctl` command line. See [all features](docs/FEATURES.md).

## Fast

The rule engine, traffic counting, search, blocklists, detectors and parsers are in Rust, with no third-party crates.

| | 0.2.1 | 0.3.0 |
|---|---|---|
| Deciding a connection, 1,600 rules | 47 µs | 3 µs |
| Loading 572,000 blocklist entries | 1.9 s | 0.3 s |
| Network Monitor, a busy week open | 16% of a CPU core | 2.5% |
| Opening a 50 MB capture | 1.1 s | 0.06 s |

Measured on one Mac during development.

## How eNGF compares

| | eNGF | Little Snitch | LuLu | Egron |
|---|---|---|---|---|
| Source | AGPL-3.0-or-later | Commercial | GPL-3.0 | AGPL-3.0-or-later |
| Price | Free, donations | Paid | Free | Free, some features paid once |
| Incoming connections | Yes | Yes | No | Yes |
| Rules by country | Yes | No | No | Yes |
| Reputation lookups and AI verdict in the alert | Yes | AI through the vendor (paid feature) | VirusTotal in the browser | No |
| AI on your own Mac | Yes | No | No | No |
| Top to bottom rule order | Optional | No | No | No |
| Encrypted DNS | DoT, DoH, DoQ | DoT, DoH, DoQ | No | DoT, DoH, DoQ |
| Manages the hosts file | Yes | Not stated | No | No |
| Subscribed rule groups | Deny rules and lists | Yes | No | Yes (paid feature) |
| Known flaws (CVE) of programs | Yes | Not stated | No | No |
| Unknown connections while the app is closed | Allowed, or blocked if you choose | Blocked during a macOS update; otherwise not stated | Allowed | Allowed, or blocked if you choose |
| Blocklists follow DNS aliases | Yes (off by default) | Not stated | No | No |
| Server for AI apps (MCP) | Yes (off by default) | Not stated | No | No |

From each project's own pages and open source code in December 2026, not from testing. The [full comparison](docs/COMPARISON.md) covers twelve tools and lists what eNGF does not have.

## Install

eNGF runs on macOS 15 or later, on Macs with Apple silicon and with an Intel processor, from the same download. **Intel: built, but not tested on a real Mac.** If you use one, please [report](https://github.com/usenetj23/engf/issues) what works and what does not.

1. Download the disk image from the [latest release](https://github.com/usenetj23/engf/releases/latest) and drag **eNGF** into **Applications**. macOS runs the filter only from there.
2. Open it and allow the extension in **System Settings › General › Login Items & Extensions › Network Extensions**, then allow the content filter.

Until then eNGF only monitors and cannot block. It updates itself. To remove it, choose **Uninstall eNGF…** in the eNGF menu ([by hand](UNINSTALL.md)).

To build it yourself you need Xcode, Rust and an Apple developer team with the Network Extension capability: see [CONTRIBUTING.md](CONTRIBUTING.md).

### Verify your download

```bash
gh release verify-asset v0.6.0 eNGF-0.6.0.dmg -R usenetj23/engf
shasum -a 256 eNGF-0.6.0.dmg
spctl -a -vv /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

The checksum is in the release. An official build says `source=Notarized Developer ID` and `TeamIdentifier=2A2899WYBX`.

## Privacy

Rules, history and settings stay on your Mac. eNGF looks for its own updates once a day, which you can turn off, and connects anywhere else only for what you switch on or start. [docs/PRIVACY.md](docs/PRIVACY.md) lists every connection it can make and what each one receives.

## Support and contribute

eNGF is free and every feature works without paying. If you want to support it: [GitHub Sponsors](https://github.com/sponsors/usenetj23).

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately, as described in [SECURITY.md](SECURITY.md). [docs/RULES.md](docs/RULES.md) explains how rules are matched.

## Credits and license

eNGF started from [Egron](https://github.com/Azzurriii/egron) and uses detectors rewritten from [Wiretap](https://github.com/aixisstudio/Wiretap). IP geolocation and networks by [DB-IP](https://db-ip.com) (CC BY 4.0). The look of the globe was inspired by [Orbite](https://github.com/MatisMLDR/Orbite). [NOTICE.md](NOTICE.md) names all code and data from others.

[GNU Affero General Public License v3.0 or later](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) about the name and icon.
