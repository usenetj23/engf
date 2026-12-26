# eNGF and other tools

What eNGF and other network monitors and firewalls can do, function by function.

**Read this first.** The facts about other products come from their own websites, READMEs and documentation, read between
8 and 12 December 2026 and checked again on 26 December against their product pages, READMEs and release notes (help
pages were not read again). None of them was installed or tested for this page. "Not stated" means the pages read did not say,
not that the feature is missing. Products change quickly: check the source before relying on a row. This page was
written by the eNGF project, so read it with that bias in mind.

| Product | Version read | Source |
|---|---|---|
| eNGF | 0.5.1 | [README](../README.md), [features](FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.8.1 | README, changelog, rules, issues |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 December 2026) | product, order and release notes pages, help |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | product page, README |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (FreeSnitch until 1.6.0) | 1.6.0 | README, release notes, command line guide |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, FEATURES, LIMITATIONS |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.1 | README, COMPARISON, FIREWALL |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | features, changelog, help, its comparison pages |
| [Radio Silence](https://radiosilenceapp.com/) | 3 | home page, FAQ |
| [TripMode](https://tripmode.ch/) | 3.2 | home page, release notes on Medium |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | product page, online help (written for Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | product and features pages |

## Basics

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Source | AGPL-3.0-or-later | AGPL-3.0-or-later | Commercial | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Price | Free, donations | Free, some features paid once | Paid, 30 day trial | Free | Free | Free | Free | Free |
| Commercial use | Yes | Yes | Yes, except the family license | Yes | Yes | Yes | Yes | Yes |
| System | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS, Windows, Linux | macOS 13+ |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Source | AGPL-3.0-or-later | Commercial, closed | Commercial | Commercial | Commercial | Commercial |
| Price | Free, donations | $29 once for 2 Macs, 7 day trial | $9 once, 24 hour trial | Free mode, subscription or lifetime purchase, also in Setapp | $15, 15 day trial | Free for non-commercial use with fewer functions, paid versions $10 and $25 (family packs from $15) |
| Commercial use | Yes | Yes, except the family license (one household) | Not stated; $9 is for one person, $49 for a team | Not stated; the license speaks of personal use | Not stated; the family packs are for non-commercial use | Paid versions only, except the family packs |
| System | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |

"Paid feature" means that the free version of the product does not include it. In Egron these are more than one profile,
switching profiles by network, blocklists, application groups, rules on a schedule, importing, exporting and subscribing
to rules, and exporting traffic. Building Egron from source unlocks them.

## Filtering and rules

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blocks per application on macOS | Yes | Yes | Yes | Yes | Yes, firewall build | Yes | No, `pf` cannot match a process | No, `pf` rules cover the whole Mac |
| Incoming connections | Yes | Yes | Yes | No, outgoing only | Yes | Yes | Not stated | Not stated |
| Holds a new connection and asks | Yes | Yes | Yes | Yes | Yes | Yes | Linux only | Only lookups sent to its DNS proxy |
| Rules by country | Yes | No ([#82](https://github.com/Azzurriii/egron/issues/82)) | No such condition in its help | Not stated | Not stated | Not stated | Not stated | Not stated |
| Temporary rules | Yes | Yes | Yes | Yes | Yes | Yes | Not stated | Listed in its rules manager; its alert offers once or permanent |
| Profiles that switch by themselves | By network (subnet and router), phone hotspot, VPN state, schedule, the day's data or during calls | By network (paid feature) | By network | No, switched by hand | By network (router) | By network | By Wi-Fi | No, only Default is enforced |
| Blocklists | Yes | Yes (paid feature) | Yes | Yes | Names through its DNS proxy, addresses from feeds | Yes | Tracker and threat lists | Yes, through its experimental DNS proxy |
| Rules in a top to bottom order, as on network firewalls | Optional | No | No, by precedence | Not stated | By priority number | Not stated | Not stated | By priority number |
| Subscribed rule groups | Yes, Deny rules and lists only | Yes (paid feature) | Yes | Not stated | Not stated | Not stated | Not stated | Not stated |
| Imports `.lsrules` | Rules and lists, also LuLu and OpenSnitch rules | Yes, also LuLu rules (paid feature) | Own format | Not stated | Not stated | Blocklists | Not stated | No, import is not implemented |
| Data or speed limits per application | Daily data limit that warns, then blocks; speed limit for TCP | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| Rules for a program and everything it starts | Yes | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| Sends an application through a chosen route | Interface, SOCKS5 or HTTP proxy, or another server | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Blocks per application on macOS | Yes | Yes | Yes, whole applications | Yes, whole applications, while turned on | Yes | No, `pf` rules cover the whole Mac |
| Incoming connections | Yes | Yes | Not stated | Not stated | Yes | Yes |
| Holds a new connection and asks | Yes | Yes, in its Ask mode; a new installation starts in Learn | No, no pop-ups | No, new applications are blocked (or allowed, by choice) | Yes, for Ask rules | No |
| Rules by country | Yes | Yes | Not stated | Not stated | Not stated | Yes (paid feature) |
| Temporary rules | Yes | Yes | Not stated | Not stated | Yes | Not stated |
| Profiles that switch by themselves | By network (subnet and router), phone hotspot, VPN state, schedule, the day's data or during calls | By network or Focus | Not stated | By network, phone hotspot or schedule | No, rules have Wi-Fi and interface conditions instead | No, saved configurations switched by hand |
| Blocklists | Yes | Yes | Not stated | Not stated | No subscriptions stated, own address groups | Subscribed blacklists |
| Rules in a top to bottom order, as on network firewalls | Optional | No, the most specific wins | Not stated | Not stated | Yes, last match or first "quick" one | Not stated |
| Subscribed rule groups | Yes, Deny rules and lists only | Yes | Not stated | Not stated | Not stated | Not stated |
| Imports `.lsrules` | Rules and lists, also LuLu and OpenSnitch rules | Yes, also LuLu, OpenSnitch and Portmaster rules | Not stated | Not stated | Not stated | Not stated |
| Data or speed limits per application | Daily data limit that warns, then blocks; speed limit for TCP | Speed and daily data limits | Not stated | Data limits that warn, then block | Bandwidth limits, in a separate paid application | Bandwidth limits |
| Rules for a program and everything it starts | Yes | Not stated | Yes, child processes of a blocked application | Not stated | Not stated | Not stated |
| Sends an application through a chosen route | Interface, SOCKS5 or HTTP proxy, or another server | Not stated | Not stated | Not stated | Not stated | Not stated |

## Seeing and investigating

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| World map | A globe or a flat map, offline, with replay | Yes | Yes | Not stated | Yes | Yes | Yes | Shown, without geolocation in 0.2.4 |
| Traffic history | 12 months | 12 months | 12 months | Not stated | Yes | Charts and weekly report | Timeline up to 60 minutes | Five minute graph |
| Reputation lookups | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, Tranco, OpenHash | No | Not stated | VirusTotal in the browser | Network owner, offline; RDAP on a click | Not stated | Threat feeds, your keys | Not stated |
| Known flaws (CVE) of the programs that connect | Python, Node.js, OpenSSL and curl on your Mac; any other program at NVD and OSV on a click | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI help | Explanation and a verdict, your provider or on device | No | Research Assistant, through the vendor's server | Not stated | Not stated | Not stated | Not stated | Not stated |
| Packet capture | Capture and analyzer | No | Capture to `.pcap` | Not stated | Not stated | Export to `.pcap` | Capture and inspection | Not stated |
| Encrypted DNS | DoT, DoH, DoQ (see Limits) | DoH, DoT, DoQ | DoH, DoT, DoQ | Not stated | DoH | Not stated | DoH | DoH, in the experimental proxy |
| AI that stays on your Mac | Apple on device, Ollama, your own server | No | No, its assistant uses the vendor's server | Not stated | Not stated | Not stated | Not stated | Not stated |
| Manages the hosts file | Versions you switch | No | Not stated | Not stated | Not stated | Not stated | Only its own block entries | Not stated |
| Shortcuts app actions | Yes | No | Not stated | Not stated | Not stated | Yes | Not stated | Not stated |
| Uninstalls from the app | Yes | Yes | Yes | Yes | Yes | Not stated | Not stated | Removes its helper, the app through Homebrew |
| Lists the devices on your network | Yes, with a scan you start | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI request shown before it is sent | Yes | No AI | Yes, as Outbound describes it | Not stated | Not stated | Not stated | Not stated | Not stated |
| Command line | `engfctl`, in the app | `egron`, in the app | Yes | Not stated | Yes | Yes | Daemon and API | Not stated |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| World map | A globe or a flat map, offline, with replay | Yes, also a 3D globe | Not stated | Not stated | Not stated | Not stated |
| Traffic history | 12 months | Charts up to 1 year, hourly totals without a limit | Not stated | Reports by session, day, week and month | Not stated | `pf` log in a database |
| Reputation lookups | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, Tranco, OpenHash | Not stated | Not stated | Not stated | Not stated | Not stated |
| Known flaws (CVE) of the programs that connect | Python, Node.js, OpenSSL and curl on your Mac; any other program at NVD and OSV on a click | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI help | Explanation and a verdict, your provider or on device | Explanation and an assistant, your provider or on device | Not stated | Not stated | Not stated | Not stated |
| Packet capture | Capture and analyzer | Capture filtered by host and port | Not stated | Not stated | Not stated | Not stated |
| Encrypted DNS | DoT, DoH, DoQ (see Limits) | DoH, DoT, DoQ through its proxy | Not stated | Not stated | Not stated | Not stated |
| AI that stays on your Mac | Apple on device, Ollama, your own server | Apple on device, a local server | Not stated | Not stated | Not stated | Not stated |
| Manages the hosts file | Versions you switch | Not stated | Not stated | Not stated | Not stated | Not stated |
| Shortcuts app actions | Yes | Yes | Not stated | Yes, also AppleScript | Not stated | Not stated |
| Uninstalls from the app | Yes | Yes | No, move to the Trash | Not stated | No, move to the Trash | Not stated |
| Lists the devices on your network | Yes, with a scan you start | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI request shown before it is sent | Yes | Yes | No AI stated | No AI stated | No AI stated | No AI stated |
| Command line | `engfctl`, in the app | `outboundctl`, in the app | Not stated | Not stated | Not stated | Not stated |

## Functions eNGF does not have

| Product | Functions it describes that eNGF lacks |
|---|---|
| Little Snitch | Allow rules in subscribed rule groups (eNGF takes only Deny rules and lists); several users |
| LuLu | Nothing found since 0.2.0 added regular expressions for the server of a rule |
| Egron | A Lockdown that also stops Allow rules and the local network (that of eNGF keeps both); Allow rules in subscribed rule groups and exporting rules as `.lsrules` (both paid features) |
| FreeFirewall | `pf` blocking of addresses for every program; macOS 13 and 14 |
| Argus | Ad blocking levels for browsers; undo for any change (eNGF undoes changes to rules and groups only) |
| Wiretap | Windows and Linux; relating traffic to whether anyone was at the keyboard; flagging API keys sent in clear text or to an AI provider; a programming interface; its interface in 8 languages |
| PureFence | `pf` blocking of addresses for every program; macOS 13 and 14; its README in five more languages |
| Outbound | Speed limits for UDP and QUIC (eNGF limits TCP only); a server through which AI apps ask for rule changes; MDM settings, a signed rule feed; importing Portmaster rules; Focus filters; translations |
| Radio Silence | macOS 10.15 to 14 |
| TripMode | AppleScript |
| Vallum | Rule conditions on the Wi-Fi name (eNGF rules can depend on whether Wi-Fi, Ethernet or a VPN is in use) |
| Murus | `pf` rules for every program, NAT and port forwarding, port knocking, a notice when a new port starts listening |

## Functions that set eNGF apart

- From an alert you can check the address at the services you set up, ask your own AI model for a verdict, and answer.
- Hosts file versions, switched from the app.
- The devices on your networks, with vendor, type and system, next to the connections to them.
- Known flaws of the programs that connect or listen, next to rules that keep such a program to the servers it knows.
- Reports on new applications after 1, 3 or 7 days, with rules made from your choices.
- Programs that read passwords and keys, or encrypt many files, reported and, if you want, stopped (off by default).
- Capture, packet analysis and rules in the same app as the firewall.
- Reputation checks at services that offer free access, next to AI explanations.
- Every lookup is off until you set it up: no account, no analytics, no vendor server.

## Current limits of eNGF

- English only.
- eNGF is free for any use, but two of the services it can ask are not: VirusTotal does not allow its free API in
  commercial products or in business workflows that add no new files, and Shodan sells commercial use of InternetDB.
- A program that closes its half of a TCP DNS lookup early gets no answer with DNS Protection on (a macOS limit).
- Speed limits apply to TCP only; UDP and QUIC are not limited. Routing and speed limits need a signed build.
- Encrypted rule sync needs macOS 26.

Outbound's own comparison pages were written by its developer; facts about the other tools above come from their makers' pages.

Found a mistake? Fix the row and link the page that says so.
