<p align="center">
  <img src="Resources/AppIcon.svg" width="128" height="128" alt="eNGF logo">
</p>

<h1 align="center">eNGF</h1>

<p align="center">
  <strong>Endpoint Next-Generation Firewall for macOS.</strong><br>
  See every connection your Mac makes, and decide which ones go out.
</p>

eNGF is a network monitor and application firewall for macOS 15 or later, written in Swift and SwiftUI. It uses a Network Extension content filter to see outgoing and incoming connections per process and to allow or deny them by rule.

It is donateware: every feature is available without payment or license key. See [NOTICE.md](NOTICE.md) for its origin.

**Version 0.1.3, alpha.** This is an early public test release: it works and has been in daily use, but expect rough edges. See the [screenshots](#screenshots) and how it [compares with other tools](docs/comparison-with-other-tools.md).

## Screenshots

**Rules, in groups and sections, with suggestions and rules waiting for review**

<img src="screenshots/rules-overview.png" width="900" alt="Rules, in groups and sections, with suggestions and rules waiting for review">

**An alert for a connection no rule covers**

<img src="screenshots/alert-new-connection.png" width="431" alt="An alert for a connection no rule covers">

**Network Monitor with the rule that matched and lookups**

<img src="screenshots/network-monitor.png" width="900" alt="Network Monitor with the rule that matched and lookups">

**Connection Log: every connection as it was decided, with the reason**

<img src="screenshots/connection-log.png" width="900" alt="Connection Log: every connection as it was decided, with the reason">

**Hosts file versions, switched on with one click and coloured by syntax**

<img src="screenshots/hosts-file.png" width="432" alt="Hosts file versions, switched on with one click and coloured by syntax">

**Conversations and packets of a capture**

<img src="screenshots/captures-sessions.png" width="900" alt="Conversations and packets of a capture">

All screenshots: [docs/screenshots.md](docs/screenshots.md).

## Features

### Decide

- **First start**: restore a backup, choose how new connections are handled (including learning for three days before asking), blocklists and the rule order.
- **Alerts**: in Alert mode, a connection no rule covers is held until you allow or deny it: once, for a while, until the app quits, until you log out or restart, or permanently. An unanswered alert is denied after two minutes, unless you choose another time or Allow. The alert shows the program, its signature, the server and who operates the network, and a suggestion learned on your Mac from your own rules. The new rule can be limited to the program that started the process, to the script it runs or to the active profile, and the details show the command line and parent processes. Time, server and port can be chosen from the keyboard, and each waiting server of one application can be answered on its own. An Ask rule can **block unless you allow**, also while eNGF is not running. When a program has changed since its rule was made, **Deny This Program** blocks everything from it with one rule.
- **Second opinion**: from an alert, check the address at the services you set up, see when they disagree, and ask your AI model for an explanation with a verdict (Allow, Block or Monitor). eNGF shows what will be sent and waits for Send. Off until you configure it.
- **Waiting alerts**: minimize the alert, or keep new ones minimized, and a small bubble keeps count of what is still waiting. Its menu picks which one to answer.
- **Monitoring Only**: record and prepare rules without blocking anything, then switch filtering on.
- **Pause, Silent Allow, Silent Deny and Lockdown**: Lockdown cuts every connection except those of Allow rules and the local network.

### Rules

- Match by application, application group, host, domain, IP range, host group, port or port group, protocol, direction, interface, **country** and **This Network** (hosts on the network the Mac is plugged into). Precedence is deterministic: the most specific rule wins. See [docs/RULES.md](docs/RULES.md).
- Programs are recognised by their code signature, or by path and the exact build for unsigned tools. A path rule can cover **any version**, for programs that Homebrew, nvm and the like install in a new folder each time; allowing this way needs the same developer signature.
- A rule can cover **one script** of an interpreter (`python3`, `node`, shells and the like), and an Allow holds only while the script is unchanged. It can also **include helpers**: the tools inside an application and the programs it starts.
- **VPN kill switch**: per rule (**Only through VPN**) or for the whole Mac.
- **Edit several rules at once**, export only the selected ones, list the rules open to any server and port, sort by when a rule was added (outside top to bottom order) and keep a note per application.
- **Rule groups and sections**, temporary rules, and **Tidy Up**, which finds redundant, unused and outdated rules and can ask your AI model what to do with them.
- **Profiles** enable rule groups and blocklists, and switch by network or schedule. A profile can be bound to a network recognised by its subnet and router, not only by the Wi-Fi name, can decide about incoming connections from the local network, and can be made from a **Public Wi-Fi** preset. Each schedule can be turned off without removing it.
- **Backup** of all settings in one file, without history and keys. Restoring keeps this Mac's services, permissions and filter mode. A new installation offers to restore a backup at first start.
- **Sync between Macs** through a shared folder: rules only, or rules with profiles and settings. Each Mac reviews what the others offer, and files from another version are refused. Rules, groups, objects, blocklists and profiles can be limited to one Mac.
- **Schedules** limit when rules, separators and application groups apply, with the app open or closed.
- **Blocklists**: subscribe to one or several lists on the web (updated weekly, or as often as you choose) or import text files (read again when saved, while automatic updates are on), with per entry exceptions. A built in **Known Trackers** list and a report of which apps reached which companies.
- **Services**: block remote access tools, VPNs, social networks, messengers, AI assistants, encrypted DNS and more with one switch each.
- Import eNGF archives and `.lsrules` files, and export your rules. **Paste Rules** adds rules from JSON text, shown as sentences first. A settings lock asks for your password before changes.

### See

- **Network Monitor**: live connections by app, domain or country, with traffic rates, the matching rule and one click rules. Show only what one rule matched, or filter by state, such as the ports your programs listen on.
- **Map and Traffic**: destinations by country or city, a live graph of who your Mac talks to, and traffic per app for up to 12 months. Speeds in bytes or bits.
- **LAN Devices**: every device on your networks with its address, MAC, vendor and, after a **Scan** you start, type, model and system.
- **Connection Log**: every connection as it was decided (at most 200,000 entries), with saved filters, CSV export, who started each program and rules made straight from an entry.
- **Detections**: findings you can switch off, prioritise, send to a webhook or syslog, or turn into a block.
- **Local Services**: which programs listen on which port, the MCP servers your AI tools use, and which apps talk to AI providers.
- **Packet Captures**: record with the system's `tcpdump` (asks for an administrator password), read conversations and packets, and check saved captures against Suricata or Snort rules (a subset, after the fact).
- **Hosts**: keep versions of `/etc/hosts` with coloured syntax and switch between them in one click. Optional access without a password for your account only, a guard that writes the profile back when another program changes the file, and a DNS cache flush.
- **Rule evaluation**: most specific rule wins, or top to bottom as on network firewalls. Your order is kept when you switch between the two.
- **DNS Protection**: your own upstream resolver (including DoT and DoH), hosts overrides and refused record types. eNGF says when lookups bypass it (iCloud Private Relay, a DNS profile or a VPN's resolver). A program that closes its half of a TCP lookup early gets no answer (a macOS limit).
- **Menu bar**: speed, a traffic graph, the mode and the blocked count, with a panel for recent denials and pause controls.

`engfctl` (status, rules, alerts, temporary blocks, audit log check) builds with `swift build`; the app does not ship it yet.

## Comparison

How eNGF compares function by function with Little Snitch, LuLu, Egron, FreeSnitch, Argus, Wiretap and PureFence, including what eNGF does not have: [docs/comparison-with-other-tools.md](docs/comparison-with-other-tools.md).

## Install

**Requirements:** macOS 15 or later.

Download the disk image from the Releases page of this repository and drag **eNGF** into **Applications**: macOS only runs the filter extension from `/Applications`.

**Build it yourself:** Xcode and an Apple developer team with the Network Extension and System Extension capabilities. Build the app from `App/eNGF.xcodeproj`, scheme **eNGF App**, as described in [CONTRIBUTING.md](CONTRIBUTING.md), then copy it to `/Applications`. Open it, allow the extension in **System Settings › General › Login Items & Extensions › Network Extensions**, and allow the content filter when prompted.

Until the extension is approved, eNGF runs in monitor only mode: it shows connections but cannot block them. The status indicator shows the current mode.

To remove eNGF, choose **Uninstall eNGF…** in the eNGF menu or in Settings, General; you can keep your rules and history. [UNINSTALL.md](UNINSTALL.md) covers removing it by hand and starting from a clean install.

## Verify your download

Compare the SHA-256 of the disk image with the one in the release notes, and check who signed the app:

```bash
shasum -a 256 eNGF-0.1.3.dmg
spctl -a -vv /Applications/eNGF.app
codesign --verify --deep --strict /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

An official build says `source=Notarized Developer ID` and `TeamIdentifier=2A2899WYBX`.

## Privacy

- Rules, history and settings are stored locally.
- No account, no analytics, no eNGF server.
- Sync is off until you add a folder. eNGF then writes your rules and groups (which name applications, file paths and servers) to a file there, and with Rules, profiles and settings chosen also your profiles and settings; if the folder is iCloud Drive, OneDrive, Dropbox or a network share, that service carries it. Keys and history are never written. What another Mac offers is applied only after you review it.
- Report a Problem shows you the diagnostics, with names, addresses and hosts removed, and sends nothing: you submit the GitHub issue in your browser.
- eNGF makes only these connections itself, and none carries your data:
  - GitHub (`github.com`), once a day and when you press Check Now, for the update feed (`appcast.xml` of this repository's latest release). Nothing about you or your Mac is sent beyond what any web request carries. You can turn the check off in Settings, General.
  - DB-IP (`download.db-ip.com`), only if you download the city database for the Map or press Update Now for the country and network owner databases (location rules and the owner shown on alerts), and once a month for each database whose monthly update you turn on. All lookups stay on your Mac.
  - The SANS Internet Storm Center (`isc.sans.edu`), only if you turn on Look up ports at SANS ISC in Settings and click Look Up Port. It receives the port number and nothing else. Its data is licensed for non-commercial use.
  - The address of each blocklist you subscribe to, once when you add it and then once a week, or as often as the list asks or you choose (hourly at most). eNGF never subscribes on its own.
  - The threat-intelligence provider you enable in Settings (AbuseIPDB, OTX, VirusTotal or your own OpenCTI). Off by default; only the remote address is sent for a verdict, when you ask, or by itself if you turn on Check new addresses automatically (off by default). Verdicts are kept on this Mac for 30 days, so an address is not sent again while its answer is fresh. With VirusTotal chosen, Check at VirusTotal sends the one address, host name or URL you picked, only when you click. With a Shodan key entered, Look Up at Shodan sends the one public address you picked, only when you click; if Shodan refuses it for your plan, the same address is asked of Shodan InternetDB (`internetdb.shodan.io`, no key, free for non-commercial use). With a Censys token entered, Look Up at Censys sends the one public address you picked, only when you click. With a urlscan.io key entered, Look Up at urlscan.io searches `urlscan.io` for the one public host name or address you picked, only when you click; nothing is submitted for scanning. Look Up at Tranco sends the one domain you picked to tranco-list.eu, only when you click, with no key and nothing else.
  - The AI you choose for explanations. Off by default, and used only when you click Explain, Recommend or Ask Again, and by default only after you have seen the text and pressed Send: your own OpenAI compatible server, the Apple on-device model (macOS 26, nothing leaves the Mac), Ollama on this Mac, or OpenAI, Anthropic, Google Gemini or OpenRouter with your own key (kept in the Keychain). List Models asks that provider for its models. What is sent is the connection's description (app, signature, address, port, names and verdicts shown on it, or for a rule in Tidy Up its app, server, port, finding and up to five recorded destinations, or for a packet capture its digest: conversations and signals, plus readable text from the packets only when the model is on this Mac).
  - Your DNS resolver, for the host name behind an address, only with Look up host names turned on or when you click Look Up on a prompt.
  - The webhook address you enter in Settings (Discord, Slack or Telegram). Off by default; only the text of new critical findings, and of the kinds you switch Webhook on for in Detections, is posted.
  - Your DNS resolver, for `example.com`, when you run the checks in Settings > Diagnostics.
  - A random name under `dnscheck.engf.test`, only with DNS Protection on, to see whether lookups bypass it. eNGF's own DNS proxy answers it; it reaches another resolver only when lookups do bypass eNGF, and that resolver can then tell that eNGF is in use.
  - The devices of your own private networks, only when you press Scan in LAN Devices: a ping of each address, then NetBIOS, SNMP (community `public`), SSDP, MikroTik discovery, and SSH, HTTP, Modbus and EtherNet/IP identification of the hosts present. Bonjour browsing of the local network runs while the app does.
  - The syslog server you enter in Settings. Off by default; each new finding is sent to it unencrypted over UDP.
  - `http://127.0.0.1:<port>/v1/models` on this Mac, only when you click Ask for Models in Local Services.
  - The upstream DNS resolver you enter for DNS Protection. Off by default; when on, eNGF forwards the lookups it does not block or override. With no upstream entered they go to the server your Mac would have asked anyway.
- "You" on the Map is the country set in Language & Region, found offline. You can pin your own spot instead (right-click the map), or choose Location Services in Settings: macOS then works out the Mac's position, which eNGF rounds to about a kilometer, uses only for the Map and never stores.
- The Map uses Apple Maps by default, which loads map imagery from Apple for the area on screen. Choose the Outlines style to keep the Map fully offline: eNGF then draws it from bundled data.

Local Services reads, only while it is open, the output of `lsof` and `ps` and the MCP settings files of Claude Code, Claude Desktop, Cursor, VS Code, Windsurf, Codex, Gemini CLI, Zed and LM Studio. Environment values and headers are not read into the app, and arguments that look like keys are masked. Nothing of it is stored or sent anywhere.

## How it works

eNGF has two parts: the app you interact with, and a content filter that runs as a system extension using Apple's [Network Extension](https://developer.apple.com/documentation/networkextension) framework. The filter sees each new connection, checks it against your rules and either allows it, blocks it, or holds it while the app asks you. Rule evaluation is deterministic, so the same connection always gets the same answer.

[docs/RULES.md](docs/RULES.md) covers rule matching and precedence in detail.

## Disclaimer

eNGF is provided as is, without warranty of any kind. Using it does not guarantee that your Mac, your data or your network are protected: it can miss connections, allow what you meant to block, block what you meant to allow, or stop working. You are responsible for your rules, your decisions and how you use it. To the extent the law allows, the author and contributors are not liable for any loss or damage from using eNGF or from being unable to use it. Sections 15 and 16 of the [license](LICENSE) set this out in full. The same notice is shown in the app at first start and in Settings, General, About.

## Support the project

eNGF is a hobby project and completely free: every feature works without paying. If it is useful to you, a coffee through [GitHub Sponsors](https://github.com/sponsors/usenetj23) is a thank you for the work, never a condition.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Credits

- IP geolocation by [DB-IP](https://db-ip.com) (CC BY 4.0)
- Optional list presets: [CERT Polska](https://cert.pl) domains, [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [Steven Black hosts](https://github.com/StevenBlack/hosts) (MIT), [Peter Lowe](https://pgl.yoyo.org/adservers/), [KADhosts](https://github.com/FiltersHeroes/KADhosts), [Tor Project](https://check.torproject.org) exit nodes, [Feodo Tracker](https://feodotracker.abuse.ch) (CC0)
- Map outlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m and 1:50m (public domain)
- [Public Suffix List](https://publicsuffix.org) (MPL 2.0, unmodified)
- Country flags from [flag-icons](https://github.com/lipis/flag-icons) 7.2.3 (MIT), drawn to PNG by `scripts/render-flags.swift`
- Detection ideas, traffic classification lists and C2 fingerprints from [Wiretap](https://github.com/aixisstudio/Wiretap) (AGPL-3.0; the C2 fingerprint table is CC0)
- Known trackers derived from the [Exodus Privacy](https://reports.exodus-privacy.eu.org/en/trackers/) tracker database (ODbL 1.0) by `scripts/build-trackers` (Rust)

## License

eNGF is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) about names and icons.
