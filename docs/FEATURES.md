# Features

Everything eNGF does, by topic. The [README](../README.md) shows the main windows.

## Decide

- **Alerts**: in Alert mode, a connection no rule covers is held until you allow or deny it: once, for a while, until the app quits, until you log out or restart, or permanently. An unanswered alert is denied after two minutes, unless you choose another time or Allow. The alert shows the program, its signature, the server and who operates the network, and a suggestion learned on your Mac from your own rules. The new rule can be limited to the program that started the process, to the script it runs or to the active profile, and the details show the command line and parent processes. Time, server and port can be chosen from the keyboard, and each waiting server of one application can be answered on its own. An Ask rule can **block unless you allow**, also while eNGF is not running. When a program has changed since its rule was made, **Deny This Program** blocks everything from it with one rule. **Allow Similar** allows the whole registrable domain instead of one host, and the alert shows the developer's Internet Access Policy when the app ships one.
- **While eNGF is closed**: rules keep applying, and connections it would ask about are allowed, or blocked if you choose so in Settings, Protection. What macOS needs to look up names, and eNGF itself, stay allowed.
- **Second opinion**: from an alert, check the address at the services you set up, see when they disagree, and ask your AI model for an explanation with a verdict (Allow, Block or Monitor). eNGF shows what will be sent and waits for Send. Off until you configure it.
- **Waiting alerts**: minimize the alert, or keep new ones minimized, and a small bubble keeps count of what is still waiting. Its menu picks which one to answer. Neither the alert nor the bubble opens over a full screen application: connections stay held and time out as usual.
- **First start**: restore a backup, choose how new connections are handled (including learning for three days before asking), blocklists and the rule order.
- **Monitoring Only**: record and prepare rules without blocking anything, then switch filtering on.
- **Languages**: English, Chinese (Simplified), French, German, Italian, Polish and Spanish, as chosen in macOS or in Settings, General, Language. `engfctl`, exported files, the audit log, syslog and webhooks stay in English.
- **Pause, Silent Allow, Silent Deny and Lockdown**: Lockdown cuts every connection except those of Allow rules and the local network.

## Rules

- Match by application, everything one **developer** signs, application group or **tag**, host, domain, **regular expression**, IP range, host group, port or port group, protocol, direction, interface, **country** and **This Network** (hosts on the network the Mac is plugged into). A rule can apply only while Wi-Fi, Ethernet or a VPN is in use. Precedence is deterministic: the most specific rule wins. See [docs/RULES.md](RULES.md).
- Programs are recognised by their code signature, or by path and the exact build for unsigned tools. A path rule can cover **any version**, for programs that Homebrew, nvm and the like install in a new folder each time; allowing this way needs the same developer signature.
- A rule can cover **one script** of an interpreter (`python3`, `node`, shells and the like), and an Allow holds only while the script is unchanged. It can also **include helpers**: the tools inside an application and the programs it starts.
- **Kill switches**: per rule **Only through VPN** or only while the public exit address is in chosen countries, or for the whole Mac (**Block connections outside a VPN**).
- **Test a Connection** shows which rule would decide a connection you describe, and **Undo and Redo** cover the last 10 changes to rules and groups.
- **Preview Impact** shows which connections of the last 7 days a rule or a profile would newly deny, allow or ask about, before you save or switch.
- **Risky changes are put back unless you keep them**: after turning on Silent Deny, blocking outside a VPN or a rule that denies everything, eNGF returns to the earlier setting unless you confirm in time, also when the app is closed.
- **Edit several rules at once**, export only the selected ones, list the rules open to any server and port, sort by when a rule was added (outside top to bottom order) and keep a note per application.
- **Network objects** give an address, range or name a name of your own. Make one where you see the address: in the rule editor, the rule list, the Network Monitor, the Connection Log, LAN Devices or a capture. The rule list shows servers by these names, and a button looks up what a device calls itself.
- **Rules the filter cannot use**, such as one with a broken regular expression, are marked in the list, and a strip in the main window stays until the filter runs the rules shown.
- **Sync** of rules and groups, optionally with profiles and settings, between Macs through a folder you choose, reviewed before anything applies, optionally encrypted for the Macs you trust (macOS 26).
- **Rule groups and sections**, temporary rules, and **Tidy Up**, which finds redundant, unused and outdated rules and can ask your AI model what to do with them.
- **Profiles** enable rule groups and blocklists, and switch by network, phone hotspot, VPN state, schedule, the data used that day or during calls. A profile can be bound to a network recognised by its subnet and router, not only by the Wi-Fi name, can decide about incoming connections from the local network, and can be made from a **Public Wi-Fi** preset, or from an **AI Agent** setup that limits an agent and the programs it starts to the services you tick or to the domains it reached in your log, or from a **Package Managers** setup that keeps package managers and their install scripts to their registries. Each schedule can be turned off without removing it.
- **Backup** of all settings in one file, without history and keys, and by itself a copy of each of the last 7 days. Restoring keeps this Mac's services, permissions and filter mode. **Back Up with Keys** holds all settings with the API keys of the services, blocklist feeds and AI providers, encrypted with AES-256-GCM under a key made from a password you choose (PBKDF2-SHA256), to move to a new Mac; Restore Everything takes all of it.
- **Schedules** limit when rules, separators and application groups apply, with the app open or closed.
- **Blocklists**: subscribe to one or several lists on the web (updated weekly, or as often as you choose) or import text files (read again when saved, while automatic updates are on), with per entry exceptions. **Show Recorded Matches** tells which recorded connections a list names, also while it is off. They can also **follow DNS aliases** and block a tracker behind a site's own name (CNAME, off by default). A download that lost more than half of its entries waits for your approval while the last copy goes on blocking. A list can be **report only**, to try it before it blocks, and can have its own DNS answer. A built in **Known Trackers** list and a report of which apps reached which companies.
- **Own applications and tags**: describe a service by domains, ports and byte patterns, tag application groups, and write one rule for every program with a tag.
- **Connection rates, protocol and port**: warn about or block a program that opens too many connections, report scans from this Mac, and end connections whose protocol does not fit the port (all off by default).
- **Services**: block remote access tools, VPNs, social networks, messengers, AI assistants, encrypted DNS and more with one switch each, or only the **telemetry** of apps: Microsoft (Office, Edge, VS Code), Adobe, Slack, Firefox, Brave, Google (Gemini and Chrome's network reports), Safari and Spotlight, Docker Desktop, Claude, GitHub Copilot and Homebrew.
- **Rule group subscriptions**: follow a `.lsrules` file on the web. Its Deny rules and lists are shown before they are taken and updated every week; its Allow and Ask rules are never taken.
- Import eNGF archives, `.lsrules` files, LuLu rule exports and OpenSnitch rules, and export your rules. **Paste Rules** adds rules from JSON text, shown as sentences first. **Describe Rules** has your AI model write them from plain words. A settings lock asks for your password before changes, and can hide rules and activity until then.

## See

- **Network Monitor**: live connections by app, domain, country, direction, network or helper, with traffic rates, the matching rule, each rule condition met or not, and one click rules. Search by field (`app:`, `host:`, `service:`, `ip:`, `port:`, `network:`, `interface:` and more) and save searches. The details of a connection and of a log entry name the service of a known host (`i.scdn.co`: Spotify); alerts do not, since a program can claim any host name. Show only what one rule matched, filter by state, such as the ports your programs listen on, or hide one app's connections.
- **Map**: a globe drawn by eNGF itself, offline, that turns, zooms down to single cities and unrolls into a flat map. Lines are as thick as the data they carried, blocked ones are dashed, and light runs along those with traffic now. **Replay** plays the period back on a timeline. A country or city can be followed alone, shown in the Network Monitor or blocked.
- **Traffic**: the speed now against the peak of the period, data, connections and denials compared with the period before, the largest spikes with the applications behind them, and **Traffic Flow** from application through country, network or kind of traffic to the site, for up to 12 months. Speeds in bytes or bits.
- **Traffic graph**: **LAN** shows your network around its router with devices by kind, **WAN** who this Mac talks to by application, country, network or kind of traffic, and **All** both. A click opens a group down to one host, and a right click offers rules and filters.
- **LAN Devices**: every device on your networks with its address, MAC, vendor and, after a **Scan** you start, type, model and system.
- **Logs**: one window with a topic list: every connection as it was decided (at most 200,000 entries) with saved filters, CSV export, who started each program and rules made straight from an entry, plus routing, inspection, DNS lookups, alarms and configuration changes.
- **Quarantine**: reports on new applications after 1, 3 or 7 days: every connection, what eNGF suggests to allow, ask about or block and why, lookups at the services you set up, and the rules made from your choices. Optionally a new application is let through while watched, or blocked until its report is answered.
- **Known flaws** (off by default for the lists): the version of a program that connects or listens, a newer one, the end of support and its known flaws, those used in attacks first. Python, Node.js, OpenSSL and curl are compared on this Mac with public lists; for any other program one click asks NVD and OSV.
- **Detections and Incidents**: findings you can switch off, prioritise, send to a webhook or to syslog (UDP, TCP or TLS), capture and hand to an analyzer of your own by itself, or turn into a block, several at once; incidents join one program's or host's findings with a timeline, ATT&CK techniques and a confidence level, and each can be marked open, reviewed or resolved. Optional encrypted evidence (the first bytes of a flow) for critical findings. Among the findings: a country that is new for a program (after a week of learning), an **Unusual Upload** (far more sent in a day than the application usually sends), a **New Listening Port** open to the network, and the first use of an **Industrial Protocol** (S7comm, Modbus or OPC UA). Add **custom rules** of your own or import Sigma rules.
- **Configuration Overview**: every protection feature in one place, with its state, where it is set and the rules and apps that use it. **Where Used** for groups, schedules, profiles and lists, and named **snapshots** of the configuration with a difference and restore. An automatic **configuration history** records who changed the setup and when, and eNGF reports changes made while it was closed.
- **Security Audit and Mac Benchmark** (in Alerts): how this Mac is set up, and a check against the recommendations of the CIS Apple macOS Benchmark with a score per level. eNGF only reads the settings. [How it works](MAC_BENCHMARK.md)
- **Statistics and reports**: changes against the previous day, week or month, and PDF reports on demand or on a schedule to a folder you choose.
- **Ask About Traffic**: a question in plain words. Your AI model picks what to look up, and eNGF counts the answer.
- **One filter everywhere**: an app, country or period chosen once narrows the Monitor, Logs, Map and Traffic, which also share one search. Its fields are `app:`, `host:`, `service:`, `ip:`, `port:`, `network:`, `interface:`, `state:`, `user:` and more, and an exclamation mark excludes.
- **Local Services**: which programs listen on which port, the MCP servers your AI tools use and what is worth knowing about their settings (packages without a fixed version, plain HTTP, keys in clear text, a folder argument that is the whole disk or home folder), and which apps talk to AI providers. Arguments, addresses and names that look like keys are masked, and a settings file or entry that cannot be read is named.
- **Local Models** (in Local Services): what Ollama, LM Studio, llama.cpp, MLX and other AI models on your Mac, and the programs they started, were seen to send to the internet and to the local network, and a switch that makes a rule against it. The programs that use a model are listed apart, with their own internet traffic: they can still send your conversations, and eNGF does not see what is inside.
- **Monitoring software named**: the details of an application and the connection question say when a program is endpoint protection, data loss prevention, device management or a web filter of an organization, and what software of this kind can do. Told by its Developer ID signature, for information only. [The list and its sources](MONITORING_SOFTWARE.md)
- **Packet Captures**: record with the system's `tcpdump` (asks for an administrator password), read conversations and packets, and check saved captures against Suricata or Snort rules (a subset, after the fact).
- **Hosts**: keep versions of `/etc/hosts` with coloured syntax and switch between them in one click. Optional access without a password for your account only, a guard that writes the profile back when another program changes the file, and a DNS cache flush.
- **Rule evaluation**: most specific rule wins, or top to bottom as on network firewalls. Your order is kept when you switch between the two.
- **DNS Protection**: your own upstream resolver (including DoT, DoH and DoQ) with a cache, a resolver per application or per domain in a profile, backup resolvers when Cloudflare, Google or Quad9 are blocked, hosts overrides and refused record types. **System Encrypted DNS** hands macOS a resolver of its own. eNGF says when lookups bypass it (iCloud Private Relay, a DNS profile or a VPN's resolver). The warning about a bypass has not yet been seen live. A program that closes its half of a TCP lookup early gets no answer (a macOS limit).
- **Menu bar**: speed, a graph or meter, the mode, blocked connections and more, with a panel you arrange yourself. See [Menu bar](#menu-bar).
- **Routing**: send an app's connections through a chosen interface, a SOCKS5 or HTTP proxy, another server you name, or the interface on a known network such as your phone's hotspot, with a kill switch when the route is gone. See the route each connection really took, switch to another link when the first one gets slow, and block chosen apps during a call or a game.
- **Inspection** (off by default): names the protocol of each allowed connection from its first bytes, flags a protocol that does not fit its port, and runs Suricata or Snort style rules on live connections, with an optional drop and applications that are never dropped. Eleven ready rules find **API keys in clear text**, such as those of Anthropic, OpenAI, GitHub and Stripe, in the first 2 KB of a connection at most. Reports weak negotiated TLS and can block it. Nothing is decrypted.
- **Limits per application**: a daily data limit that warns and then blocks until midnight, and a speed limit for TCP and QUIC, with other UDP (calls, games) by choice.
- **Network Tools**: DNS benchmark, ping, Wi-Fi, interfaces and a site check that names the first failing step.
- **Widgets** for the desktop and Notification Center, and `engfctl explain`, which says why a connection was allowed or blocked.

## Guard files and programs

All of this is off by default and set in Settings, Protection. Everything but the Tripwire uses eNGF's Endpoint Security extension, which needs your approval and Full Disk Access.

- **Tripwire**: canary files that no program should touch and a decoy port, with a finding when something does.
- **Packet Capture Access**: which programs may open the capture devices of macOS.
- **Passwords and Keys**: a finding when a program reads files with passwords and keys, or a denial. eNGF can ask about each new server for ten minutes after such a read. It can also watch the **.env files** of your projects that hold an API key or a private key. For everything but signed apps, an Allow then holds in one project only.
- **eNGF's Files**: notes or denies changes to eNGF's own data and extensions by other programs.
- **Programs That May Not Open** and **Downloaded Programs**: stop the programs you choose, and ask before downloaded programs and scripts open.
- **Files Encrypted Quickly**: watches for a program that encrypts many files.
- **Process Tree**: follows which program started which, so rules and the log know the programs above one that connects.
- **System Notices**: findings for new launch items, remote logins, malware macOS found, changed shell startup files and suspicious uses of macOS tools.

## Menu bar

Shape the menu bar item and the panel behind it in Settings, General, Menu Bar. The pictures are drawn by eNGF itself with example traffic.

**The item**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/0.6.0/menu-bar-item-dark.webp">
  <img src="images/0.6.0/menu-bar-item-light.webp" width="900" alt="Looks of the menu bar item: icons, graphs, speed, status symbols and the flash when a connection is blocked">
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
  <source media="(prefers-color-scheme: dark)" srcset="images/0.6.0/menu-bar-panel-dark.webp">
  <img src="images/0.6.0/menu-bar-panel-light.webp" width="900" alt="The menu bar panel: the standard layout, one with chosen sections and widgets, and the widget editor">
</picture>

- **Sections** you turn on and drag into order: traffic and apps, recently denied, widgets, profile and hosts file, top apps now, latest findings, link in use, blocked today.
- **Widgets** you add, remove, resize and reorder in the panel itself, with **Edit Widgets**: denied, allowed, sent, received and total traffic of the last 24 hours, current speed, speed gauges, open connections, rules and DNS encryption. Most have a small and a large size; right click one for related screens.
- **Current speed above the chart**: always, never, or only while the menu bar item does not show it.
- **Detach** the panel into a window that stays on top, by its button, by dragging the eNGF name, or with a keyboard shortcut from any application.

## Command line

`engfctl` covers most of the app from a script: rules (list, show, add from JSON, edit, move, enable, delete, import, export), rule groups, tags, application, host and port groups, schedules, profiles, blocklists, services, modes, lockdown and pause, detections, findings and waiting connections, a log query, a traffic summary, DNS settings and a list of allowed settings, all with `--json` and documented exit codes, plus captures, backup and restore, temporary blocks and the audit log check. Changes go through the same code as the interface, refuse while eNGF is locked and are written to the audit log. A change that may loosen protection waits for your yes in eNGF, on by default. The [reference](ENGFCTL.md) lists every command. It ships in the app. Turn it on in Settings, Privacy & Data, then link it onto your PATH:

```bash
ln -s /Applications/eNGF.app/Contents/Resources/engfctl /usr/local/bin/engfctl
```

`engfctl mcp` is a server for AI apps (Model Context Protocol, off by default): an app such as Claude Desktop or Claude Code reads the status, rules, connection log and findings and proposes changes. Every change waits for your yes in eNGF. [Setup and limits](MCP.md).
