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

**Version 0.2.1, a test release.** It works and has been in daily use, but expect rough edges. The stable release is planned as 1.0. See the [screenshots](#screenshots) and how it [compares with other tools](docs/comparison-with-other-tools.md).

## Screenshots

Version 0.2.1, with the data of a real Mac cut down to well known applications and servers. The pictures follow the light or dark appearance of your browser.

**Network Monitor: live connections, with the rule that matched and why**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/network-monitor-dark.webp">
  <img src="docs/images/0.2.1/network-monitor-light.webp" width="900" alt="Network Monitor with a connection selected, its rule and the conditions of that rule">
</picture>

**Rules, in groups and sections**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/rules-dark.webp">
  <img src="docs/images/0.2.1/rules-light.webp" width="900" alt="Rules by application, with matches, traffic and the inspector of one rule">
</picture>

**An alert for a connection no rule covers**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/alert-dark.webp">
  <img src="docs/images/0.2.1/alert-light.webp" width="430" alt="An alert asking whether Code may connect to GitHub">
</picture>

**What Was Blocked: the last hour, with the reason and one click to allow**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/what-was-blocked-dark.webp">
  <img src="docs/images/0.2.1/what-was-blocked-light.webp" width="400" alt="The What Was Blocked window with a tracker lookup stopped by a blocklist">
</picture>

**Traffic as a graph of who your Mac talks to**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/traffic-graph-dark.webp">
  <img src="docs/images/0.2.1/traffic-graph-light.webp" width="900" alt="Traffic graph with this Mac in the middle and servers around it">
</picture>

**Map: destinations by country and city**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/map-dark.webp">
  <img src="docs/images/0.2.1/map-light.webp" width="900" alt="World map with the connections to the United States selected">
</picture>

**Logs: every connection as it was decided, with the reason**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/logs-dark.webp">
  <img src="docs/images/0.2.1/logs-light.webp" width="900" alt="The Logs window with the newest connections">
</picture>

**Configuration Overview: every protection feature, its state and where it is set**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/configuration-overview-dark.webp">
  <img src="docs/images/0.2.1/configuration-overview-light.webp" width="900" alt="Configuration Overview with filtering, detection, DNS and traffic control">
</picture>

**Profiles, switched by network, hotspot, VPN or schedule**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/profiles-dark.webp">
  <img src="docs/images/0.2.1/profiles-light.webp" width="900" alt="The Home profile with its behaviour and automatic switching">
</picture>

**Detections you can switch off, prioritise or turn into a block**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/detections-dark.webp">
  <img src="docs/images/0.2.1/detections-light.webp" width="900" alt="Detections with the findings of the selected one">
</picture>

**Settings, every option of a tab in one picture**

<details>
<summary>General, with the menu bar options</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/settings-general-dark.webp">
  <img src="docs/images/0.2.1/settings-general-light.webp" width="620" alt="Settings, General, with the menu bar options">
</picture>

</details>

<details>
<summary>Protection</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/settings-protection-dark.webp">
  <img src="docs/images/0.2.1/settings-protection-light.webp" width="620" alt="Settings, Protection">
</picture>

</details>

<details>
<summary>Alerts</summary>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/settings-alerts-dark.webp">
  <img src="docs/images/0.2.1/settings-alerts-light.webp" width="620" alt="Settings, Alerts">
</picture>

</details>

More windows, most of them from 0.1.0: [docs/screenshots.md](docs/screenshots.md).

## Features

### Decide

- **Alerts**: in Alert mode, a connection no rule covers is held until you allow or deny it: once, for a while, until the app quits, until you log out or restart, or permanently. An unanswered alert is denied after two minutes, unless you choose another time or Allow. The alert shows the program, its signature, the server and who operates the network, and a suggestion learned on your Mac from your own rules. The new rule can be limited to the program that started the process, to the script it runs or to the active profile, and the details show the command line and parent processes. Time, server and port can be chosen from the keyboard, and each waiting server of one application can be answered on its own. An Ask rule can **block unless you allow**, also while eNGF is not running. When a program has changed since its rule was made, **Deny This Program** blocks everything from it with one rule. **Allow Similar** allows the whole registrable domain instead of one host, and the alert shows the developer's Internet Access Policy when the app ships one.
- **Second opinion**: from an alert, check the address at the services you set up, see when they disagree, and ask your AI model for an explanation with a verdict (Allow, Block or Monitor). eNGF shows what will be sent and waits for Send. Off until you configure it.
- **Waiting alerts**: minimize the alert, or keep new ones minimized, and a small bubble keeps count of what is still waiting. Its menu picks which one to answer. Neither the alert nor the bubble opens over a full screen application: connections stay held and time out as usual.
- **Monitoring Only**: record and prepare rules without blocking anything, then switch filtering on.
- **Pause, Silent Allow, Silent Deny and Lockdown**: Lockdown cuts every connection except those of Allow rules and the local network.
- **First start**: restore a backup, choose how new connections are handled (including learning for three days before asking), blocklists and the rule order.

### Rules

- Match by application, everything one **developer** signs, application group or **tag**, host, domain, **regular expression**, IP range, host group, port or port group, protocol, direction, interface, **country** and **This Network** (hosts on the network the Mac is plugged into). A rule can apply only while Wi-Fi, Ethernet or a VPN is in use. Precedence is deterministic: the most specific rule wins. See [docs/RULES.md](docs/RULES.md).
- Programs are recognised by their code signature, or by path and the exact build for unsigned tools. A path rule can cover **any version**, for programs that Homebrew, nvm and the like install in a new folder each time; allowing this way needs the same developer signature.
- A rule can cover **one script** of an interpreter (`python3`, `node`, shells and the like), and an Allow holds only while the script is unchanged. It can also **include helpers**: the tools inside an application and the programs it starts.
- **Kill switches**: per rule **Only through VPN** or only while the public exit address is in chosen countries, or for the whole Mac (**Block connections outside a VPN**).
- **Test a Connection** shows which rule would decide a connection you describe, and **Undo and Redo** cover the last 10 changes to rules and groups.
- **Preview Impact** shows which connections of the last 7 days a rule or a profile would newly deny, allow or ask about, before you save or switch.
- **Risky changes are put back unless you keep them**: after turning on Silent Deny, blocking outside a VPN or a rule that denies everything, eNGF returns to the earlier setting unless you confirm in time, also when the app is closed.
- **Edit several rules at once**, export only the selected ones, list the rules open to any server and port, sort by when a rule was added (outside top to bottom order) and keep a note per application.
- **Sync** of rules and groups, optionally with profiles and settings, between Macs through a folder you choose, reviewed before anything applies, optionally encrypted for the Macs you trust (macOS 26).
- **Rule groups and sections**, temporary rules, and **Tidy Up**, which finds redundant, unused and outdated rules and can ask your AI model what to do with them.
- **Profiles** enable rule groups and blocklists, and switch by network, phone hotspot, VPN state, schedule or during calls. A profile can be bound to a network recognised by its subnet and router, not only by the Wi-Fi name, can decide about incoming connections from the local network, and can be made from a **Public Wi-Fi** preset, or from an **AI Agent** setup that limits an agent and the programs it starts to the services you tick or to the domains it reached in your log. Each schedule can be turned off without removing it.
- **Backup** of all settings in one file, without history and keys. Restoring keeps this Mac's services, permissions and filter mode. **Back Up with Keys** holds all settings with the API keys of the services, blocklist feeds and AI providers, encrypted with AES-256-GCM under a key made from a password you choose (PBKDF2-SHA256), to move to a new Mac; Restore Everything takes all of it.
- **Schedules** limit when rules, separators and application groups apply, with the app open or closed.
- **Blocklists**: subscribe to one or several lists on the web (updated weekly, or as often as you choose) or import text files (read again when saved, while automatic updates are on), with per entry exceptions. A list can be **report only**, to try it before it blocks, and can have its own DNS answer. A built in **Known Trackers** list and a report of which apps reached which companies.
- **Own applications and tags**: describe a service by domains, ports and byte patterns, tag application groups, and write one rule for every program with a tag.
- **Connection rates, protocol and port**: warn about or block a program that opens too many connections, report scans from this Mac, and end connections whose protocol does not fit the port (all off by default).
- **Services**: block remote access tools, VPNs, social networks, messengers, AI assistants, encrypted DNS and more with one switch each.
- Import eNGF archives, `.lsrules` files, LuLu rule exports and OpenSnitch rules, and export your rules. **Paste Rules** adds rules from JSON text, shown as sentences first. A settings lock asks for your password before changes, and can hide rules and activity until then.

### See

- **Network Monitor**: live connections by app, domain, country, direction, network or helper, with traffic rates, the matching rule, each rule condition met or not, and one click rules. Search by field (`app:`, `host:`, `ip:`, `port:`, `verdict:` and more) and save searches. Show only what one rule matched, filter by state, such as the ports your programs listen on, or hide one app's connections.
- **Map and Traffic**: destinations by country or city, a live graph of who your Mac talks to, and traffic per app for up to 12 months. Speeds in bytes or bits.
- **LAN Devices**: every device on your networks with its address, MAC, vendor and, after a **Scan** you start, type, model and system.
- **Logs**: one window with a topic list: every connection as it was decided (at most 200,000 entries) with saved filters, CSV export, who started each program and rules made straight from an entry, plus routing, inspection, DNS lookups, alarms and configuration changes.
- **Detections and Incidents**: findings you can switch off, prioritise, send to a webhook or to syslog (UDP, TCP or TLS), or turn into a block, several at once; incidents join one program's or host's findings with a timeline, ATT&CK techniques and a confidence level, and each can be marked open, reviewed or resolved. Optional encrypted evidence (the first bytes of a flow) for critical findings.
- **Configuration Overview**: every protection feature in one place, with its state, where it is set and the rules and apps that use it. **Where Used** for groups, schedules, profiles and lists, and named **snapshots** of the configuration with a difference and restore. An automatic **configuration history** records who changed the setup and when, and eNGF reports changes made while it was closed.
- **Statistics and reports**: changes against the previous day, week or month, and PDF reports on demand or on a schedule to a folder you choose.
- **One filter everywhere**: an app, country or period chosen once narrows the Monitor, Logs, Map and Traffic.
- **Local Services**: which programs listen on which port, the MCP servers your AI tools use, and which apps talk to AI providers.
- **Packet Captures**: record with the system's `tcpdump` (asks for an administrator password), read conversations and packets, and check saved captures against Suricata or Snort rules (a subset, after the fact).
- **Hosts**: keep versions of `/etc/hosts` with coloured syntax and switch between them in one click. Optional access without a password for your account only, a guard that writes the profile back when another program changes the file, and a DNS cache flush.
- **Rule evaluation**: most specific rule wins, or top to bottom as on network firewalls. Your order is kept when you switch between the two.
- **DNS Protection**: your own upstream resolver (including DoT, DoH and DoQ) with a cache, a resolver per application or per domain in a profile, backup resolvers when Cloudflare, Google or Quad9 are blocked, hosts overrides and refused record types. **System Encrypted DNS** hands macOS a resolver of its own. eNGF says when lookups bypass it (iCloud Private Relay, a DNS profile or a VPN's resolver). The warning about a bypass has not yet been seen live. A program that closes its half of a TCP lookup early gets no answer (a macOS limit).
- **Menu bar**: speed, a graph or meter, the mode, blocked connections and more, with a panel you arrange yourself. See [Menu bar](#menu-bar).
- **Routing**: send an app's connections through a chosen interface, a SOCKS5 or HTTP proxy, or the interface on a known network such as your phone's hotspot, with a kill switch when the route is gone. See the route each connection really took, switch to another link when the first one gets slow, and block chosen apps during a call or a game.
- **Inspection** (off by default): names the protocol of each allowed connection from its first bytes, flags a protocol that does not fit its port, and runs Suricata or Snort style rules on live connections, with an optional drop and applications that are never dropped. Reports weak negotiated TLS and can block it. Nothing is decrypted.
- **Limits per application**: a daily data limit that warns and then blocks until midnight, and a speed limit for TCP.
- **Network Tools**: DNS benchmark, ping, Wi-Fi, interfaces and a site check that names the first failing step.
- **Widgets** for the desktop and Notification Center, and `engfctl explain`, which says why a connection was allowed or blocked.

### Menu bar

Shape the menu bar item and the panel behind it in Settings, General, Menu Bar. The pictures are drawn by eNGF itself with example traffic.

**The item**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/menu-bar-item-dark.png">
  <img src="docs/images/0.2.1/menu-bar-item-light.png" width="900" alt="Looks of the menu bar item: icons, graphs, speed, status symbols and the flash when a connection is blocked">
</picture>

| Part | Choices |
|---|---|
| Icon | eNGF mark, shield, flame or network; alone or beside the speed and graph; plain or colored by state |
| Graph | Bars, line, the last 5 minutes, or a meter of the current rate; colored or monochrome; upload and download apart or combined; scaled to the peak or to the average |
| Speed | Upload, download or both; stacked or on one line; colored or monochrome; bytes or bits |
| Updates | Every 1, 2, 5, 10, 30 or 60 seconds, as the last second or the average since the last update |
| Status | Operating mode, a symbol only in the silent modes, a warning while the filter is off, blocked connections in the last 5 minutes, alerts waiting, the active profile |
| When a connection is blocked | No flash, a grey one or a red one |
| Width | Fixed, so the icons beside it stay in place, or as wide as its text |

**The panel**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/0.2.1/menu-bar-panel-dark.png">
  <img src="docs/images/0.2.1/menu-bar-panel-light.png" width="900" alt="The menu bar panel: the standard layout, one with chosen sections and widgets, and the widget editor">
</picture>

- **Sections** you turn on and drag into order: traffic and apps, recently denied, widgets, profile and hosts file, top apps now, latest findings, link in use, blocked today.
- **Widgets** you add, remove, resize and reorder in the panel itself, with **Edit Widgets**: denied, allowed, sent, received and total traffic of the last 24 hours, current speed, speed gauges, open connections, rules and DNS encryption. Most have a small and a large size; right click one for related screens.
- **Current speed above the chart**: always, never, or only while the menu bar item does not show it.
- **Detach** the panel into a window that stays on top, by its button, by dragging the eNGF name, or with a keyboard shortcut from any application.

### Command line

`engfctl` covers most of the app from a script: rules (list, show, add from JSON, edit, move, enable, delete, import, export), rule groups, tags, application, host and port groups, schedules, profiles, blocklists, services, modes, lockdown and pause, detections, findings and waiting connections, a log query, a traffic summary, DNS settings and a list of allowed settings, all with `--json` and documented exit codes, plus captures, backup and restore, temporary blocks and the audit log check. Changes go through the same code as the interface, refuse while eNGF is locked and are written to the audit log. The [reference](docs/ENGFCTL.md) lists every command. It ships in the app. Turn it on in Settings, Data, then link it onto your PATH:

```bash
ln -s /Applications/eNGF.app/Contents/Resources/engfctl /usr/local/bin/engfctl
```

## Comparison

How eNGF compares function by function with Little Snitch, LuLu, Egron, FreeSnitch, Argus, Wiretap, PureFence, Outbound, Radio Silence, TripMode, Vallum and Murus, including what eNGF does not have: [docs/comparison-with-other-tools.md](docs/comparison-with-other-tools.md).

## Install

**Requirements:** macOS 15 or later.

Download the disk image from the Releases page of this repository and drag **eNGF** into **Applications**: macOS only runs the filter extension from `/Applications`.

**Build it yourself:** Xcode and an Apple developer team with the Network Extension and System Extension capabilities. Build the app from `App/eNGF.xcodeproj`, scheme **eNGF App**, as described in [CONTRIBUTING.md](CONTRIBUTING.md), then copy it to `/Applications`. Open it, allow the extension in **System Settings › General › Login Items & Extensions › Network Extensions**, and allow the content filter when prompted.

Until the extension is approved, eNGF runs in monitor only mode: it shows connections but cannot block them. The status indicator shows the current mode.

To remove eNGF, choose **Uninstall eNGF…** in the eNGF menu or in Settings, General; you can keep your rules and history. [UNINSTALL.md](UNINSTALL.md) covers removing it by hand and starting from a clean install.

## Verify your download

Compare the SHA-256 of the disk image with the one in the release notes, and check who signed the app:

```bash
shasum -a 256 eNGF-0.2.1.dmg
spctl -a -vv /Applications/eNGF.app
codesign --verify --deep --strict /Applications/eNGF.app
codesign -dv /Applications/eNGF.app 2>&1 | grep TeamIdentifier
```

An official build says `source=Notarized Developer ID` and `TeamIdentifier=2A2899WYBX`.

Releases from 0.2.0 on are immutable: GitHub signs an attestation of each release and its files, and nothing can be
swapped in later. With the GitHub CLI you can check that the disk image is the one published:

```bash
gh release verify-asset v0.2.1 eNGF-0.2.1.dmg -R usenetj23/engf
```

## Privacy

- Rules, history and settings are stored locally.
- No account, no analytics, no eNGF server.
- Sync is off until you add a folder. eNGF then writes your rules and groups (which name applications, file paths and servers) to a file there, and with Rules, profiles and settings chosen also your profiles and settings; if the folder is iCloud Drive, OneDrive, Dropbox or a network share, that service carries it. Secret keys and history are never written. With Encrypt for trusted Macs on, the rules file is encrypted for the Macs you trust and signed, and a card with this Mac's name and public keys is written next to it so the others can trust it. What another Mac offers is applied only after you review it.
- Inspection (Settings, Protection, Inspection, off by default) reads the first bytes of each connection inside the filter on this Mac, at most 2 KB in each direction, to name the protocol and match the rules you switch on. Nothing is decrypted, no certificate is installed, and nothing it reads leaves the Mac. It is not stored either, unless you turn on Keep evidence (next item): only the protocol name and the rules that matched reach the app.
- Record TLS posture of programs (Settings, Protection, Inspection, off by default) reads the cleartext TLS handshake of each connection inside the filter and counts, per program and day for 30 days, whether it offered TLS 1.0 or 1.1, TLS 1.3, a post-quantum key exchange and Encrypted Client Hello. Only the counts are stored; no handshake is kept, nothing is decrypted and nothing leaves the Mac.
- Keep evidence for critical findings (Settings, Privacy & Data, off by default) keeps up to 2 KB of the first bytes sent and received by a flow when a rule of the highest priority matches, or when a finding becomes critical later (a pattern, a reputation hit, a kill chain or a Priority policy) while the filter still holds the flow's first bytes (kept in memory only, at most 512 flows, two minutes and 2 MB, and only while this setting is on), with the time, program, addresses, ports and rule. It is stored locally in the history database, encrypted with a key in your Keychain, removed after 1 to 30 days (7 by default) and capped at 20 MB in all. It is never sent anywhere; a plain file exists only when you choose Export Evidence.
- Report a Problem shows you the diagnostics, with names, addresses and hosts removed, and sends nothing: you submit the GitHub issue in your browser. Its optional parts (the filter extension's log, eNGF's crash reports, permission states) are read from this Mac only when you switch them on, and are shown, redacted and size-capped, before you copy anything.
- Connections that a rule routes or gives a priority (Route via, Priority) pass through eNGF's transparent proxy on this Mac, which relays their content as the application sends it (encrypted or not). Nothing of it is read, stored or sent anywhere else; every other connection is declined by the proxy and goes directly. The proxy is set up only while such a rule exists.
- eNGF makes only these connections itself, and none carries your data:
  - OpenDNS (`resolver1.opendns.com`, 208.67.222.222), only while an enabled rule allows an application only through chosen countries (Exit country), to learn the address your traffic leaves from: one DNS question for `myip.opendns.com` over UDP, sent through the interface a rule names, and again when the network or a VPN changes and every 10 minutes. It sees what any resolver sees, your public address, and nothing else; the country is found offline. In Settings, Protection you can use an HTTPS address of your own instead. Nothing is looked up until you add such a rule.
  - GitHub (`github.com`, which hands the file and an update you install over to `release-assets.githubusercontent.com`), once a day and when you press Check Now, for the update feed (`appcast.xml` of this repository's latest release). Nothing about you or your Mac is sent beyond what any web request carries. You can turn the check off in Settings, General.
  - DB-IP (`download.db-ip.com`), only if you download the city database for the Map or press Update Now for the country and network owner databases (location rules and the owner shown on alerts), and once a month for each database whose monthly update you turn on. All lookups stay on your Mac.
  - The SANS Internet Storm Center (`isc.sans.edu`), only if you turn on Look up ports at SANS ISC in Settings and click Look Up Port. It receives the port number and nothing else. Its data is licensed for non-commercial use.
  - HaGeZi's encrypted DNS list (`cdn.jsdelivr.net`), only if you turn on Update the list of DNS over HTTPS services, then as often as the list asks (about every 8 hours, hourly after a failure). Nothing is sent but the request.
  - The address of each blocklist you subscribe to, once when you add it and then once a week, or as often as the list asks or you choose (hourly at most). eNGF never subscribes on its own.
  - The threat-intelligence provider you enable in Settings (AbuseIPDB, OTX, VirusTotal or your own OpenCTI). Off by default; only the remote address is sent for a verdict, when you ask, or by itself if you turn on Check new addresses automatically (off by default). Verdicts are kept on this Mac for 30 days, so an address is not sent again while its answer is fresh. With VirusTotal chosen, Check at VirusTotal sends the one address, host name or URL you picked, only when you click. With a Shodan key entered, Look Up at Shodan sends the one public address you picked, only when you click; if Shodan refuses it for your plan, the same address is asked of Shodan InternetDB (`internetdb.shodan.io`, no key, free for non-commercial use). With a Censys token entered, Look Up at Censys sends the one public address you picked, only when you click. With a urlscan.io key entered, Look Up at urlscan.io searches `urlscan.io` for the one public host name or address you picked, only when you click; nothing is submitted for scanning. Look Up at Tranco sends the one domain you picked to tranco-list.eu, only when you click, with no key and nothing else.
  - The AI you choose for explanations. Off by default, and used only when you click Explain, Recommend or Ask Again, and by default only after you have seen the text and pressed Send: your own OpenAI compatible server, the Apple on-device model (macOS 26, nothing leaves the Mac), Ollama on this Mac, or OpenAI, Anthropic, Google Gemini or OpenRouter with your own key (kept in the Keychain). List Models asks that provider for its models. What is sent is the connection's description (app, signature, address, port, names and verdicts shown on it, or for a rule in Tidy Up its app, server, port, finding and up to five recorded destinations, or for a packet capture its digest: conversations and signals, plus readable text from the packets only when the model is on this Mac).
  - The encrypted resolver you save under System Encrypted DNS, only after you enable it in System Settings. macOS then sends it the Mac's lookups.
  - Your DNS resolver, for the host name behind an address, only with Look up host names turned on or when you click Look Up on a prompt.
  - The webhook address you enter in Settings (Discord, Slack or Telegram). Off by default; only the text of new critical findings, and of the kinds you switch Webhook on for in Detections, is posted.
  - Your DNS resolver, for `example.com`, when you run the checks in Settings > Diagnostics.
  - The resolver you name for a domain in a profile, with one question for that domain, only when you click Test.
  - A random name under `dnscheck.engf.test`, only with DNS Protection on, to see whether lookups bypass it. eNGF's own DNS proxy answers it; it reaches another resolver only when lookups do bypass eNGF, and that resolver can then tell that eNGF is in use.
  - Network Tools, only when you click Run or Start. The DNS benchmark sends a fixed list of test names (well known sites and random names under them, never from your history) to the resolvers you chose: your system resolvers, the built in public resolvers and addresses you added; with Connect time on it also opens a TCP connection to port 443 of the first address returned for three well known sites and closes it without sending anything. Ping sends ICMP echo requests, one a second until you press Stop, to your router, 1.1.1.1, your first DNS resolver and an address you may type. The Wi-Fi status is read from this Mac and sends nothing.
  - Site Check in Network Tools, only when you type a host and click Run (a check you start). It looks the host up with your system resolver and, if you set one in DNS Protection, your encrypted resolver, connects to ports 443 and 80 of the host, and makes a TLS handshake to read its certificate; nothing is sent after the handshake and nothing but the host you typed is contacted.
  - The devices of your own private networks, only when you press Scan in LAN Devices: a ping of each address, then NetBIOS, SNMP (community `public`), SSDP, MikroTik discovery, and SSH, HTTP, Modbus and EtherNet/IP identification of the hosts present. Bonjour browsing of the local network runs while the app does.
  - Your routers, only while a rule with a link quality switch exists: one ICMP echo to the gateway of each interface those rules use, every 5 seconds. Nothing goes to the internet.
  - The syslog server you enter in Settings. Off by default; each new finding is sent to it over UDP or TCP (unencrypted) or over TLS, as you choose.
  - `http://127.0.0.1:<port>/v1/models` on this Mac, only when you click Ask for Models in Local Services.
  - A resolver you enter for one application under DNS Protection, which then gets that application's lookups.
  - A SOCKS5 or HTTP proxy you enter as a rule's route. It receives the connections that rule routes, with their destination, and carries them on; eNGF sends it no credentials. Nothing is sent to it while no enabled rule names it.
  - The upstream DNS resolver you enter for DNS Protection. Off by default; when on, eNGF forwards the lookups it does not block or override. With no upstream entered they go to the server your Mac would have asked anyway. An encrypted resolver named by host is reached at its published addresses (Quad9, Google, Cloudflare for Families, AdGuard) or at the addresses you write after it on the same line, such as `https://dns.example/dns-query 192.0.2.1`, so its name is not looked up unencrypted through your network. The certificate is still checked against the name. A resolver given by name without addresses, such as NextDNS, is looked up through your network first. When your resolvers are Cloudflare (`1.1.1.1`), Google (`dns.google`) or Quad9 (`dns.quad9.net`), all encrypted, and none of them answers (a network that blocks your chosen server), lookups go to the others of these three, in that order, reached at their published addresses, never one run by the operator you chose. eNGF tells you when that happens and tries your own server again after a while. A filtering resolver (Cloudflare for Families, AdGuard, NextDNS), any other resolver, and plain DNS, such as a Pi-hole on your network, get no backup: a backup would answer what they filter or see names meant for them.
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
- Hardware vendor names from the public registry of the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/), built by `scripts/build-oui.py`
- Country flags from [flag-icons](https://github.com/lipis/flag-icons) 7.2.3 (MIT), drawn to PNG by `scripts/render-flags.swift`
- Detectors rewritten in Swift, traffic classification lists and C2 fingerprints from [Wiretap](https://github.com/aixisstudio/Wiretap) (AGPL-3.0; the C2 fingerprint table is CC0)
- Known trackers derived from the [Exodus Privacy](https://reports.exodus-privacy.eu.org/en/trackers/) tracker database (ODbL 1.0) by `scripts/build-trackers` (Rust)

## License

eNGF is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). See [TRADEMARKS.md](TRADEMARKS.md) about names and icons.
