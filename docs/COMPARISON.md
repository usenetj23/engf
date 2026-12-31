# eNGF and other tools

English | [Deutsch](readme/COMPARISON.de.md) | [Español](readme/COMPARISON.es.md) | [Français](readme/COMPARISON.fr.md) | [Italiano](readme/COMPARISON.it.md) | [Polski](readme/COMPARISON.pl.md) | [简体中文](readme/COMPARISON.zh-Hans.md)

What eNGF and other network monitors and firewalls can do, function by function.

**Read this first.** The facts about other products come from their own websites, READMEs and documentation, read on
26 December 2026 (Egron on 28 December), and for open source products from their source code too: a "No" there can rest on the code alone. On 31 December 2026 the
versions and prices of all twelve were checked again. Egron and Wiretap had new versions, and the rows these touch were updated. Four rows were added on
that day: unknown connections while the app is closed, DNS aliases, warnings about unusual behavior, and a server for AI apps. None of the products was installed or tested for this page. "Not stated" means the sources read did not say, not that the feature is missing. Products change quickly: check the source before relying on a row. This page was
written by the eNGF project, so read it with that bias in mind.

| Product | Version read | Source |
|---|---|---|
| eNGF | 0.6.0 | [README](../README.md), [features](FEATURES.md) |
| [Egron](https://github.com/Azzurriii/egron) | 1.9.4 | README, documentation, price page, issues, source code |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 December 2026) | product, order and release notes pages, help |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | product page, README, release notes, source code |
| [FreeFirewall](https://github.com/isaaclins/freefirewall) (FreeSnitch before 1.6.0) | 1.6.0 | README, release notes, command line guide, source code |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, documentation, source code |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.2 | README, documentation, source code |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 | README, source code |
| [Outbound](https://outboundfirewall.com/features/) | 2.0.2 | features, changelog, help, its comparison pages |
| [Radio Silence](https://radiosilenceapp.com/) | 3.4 | home page, FAQ, help, license, release notes |
| [TripMode](https://tripmode.ch/) | 3.2.6 | home page, support, Mac App Store page |
| [Vallum](https://www.vallumfirewall.com/) | 6.0.1 | product page, release notes, online help (written for Vallum 4) |
| [Murus](https://murusfirewall.com/murus/) | 3.0.1 | product, features, release notes and comparison pages |

## Basics

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Source | AGPL-3.0-or-later | AGPL-3.0-or-later | Commercial | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Price | Free, donations | Free, some features $14.99 once for up to 5 Macs ($19.99 from 1 January 2027) | €59 once for one license (price of its gift card), 30 day trial; without a license the filter runs 3 hours at a time | Free | Free | Free | Free | Free |
| Commercial use | Yes | Yes | Yes, except the family license | Yes | Yes | Yes | Yes | Yes |
| System | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS (Apple silicon), Windows, Linux | macOS 13+ |
| Interface languages | 7: English, Chinese (Simplified), French, German, Italian, Polish, Spanish | 12 | Not stated | 13 | English, Russian | English | 9 | English |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Source | AGPL-3.0-or-later | Commercial, closed | Commercial | Commercial | Commercial | Commercial |
| Price | Free, donations | $29 once for 2 Macs, 7 day trial | $9 once, 24 hour trial | Free mode with the live monitor only; subscription or lifetime purchase, 7 day trial, also in Setapp | $15, five licenses $20, 15 day trial | Free for non-commercial use with fewer functions, paid versions $10 and $25 (family packs from $15) |
| Commercial use | Yes | Yes, except the family license (one household) | Not stated; the license speaks of personal use, $49 covers a whole team | Not stated; the license speaks of personal use | Not stated; the family packs of its bundles are for non-commercial use | Paid versions only, except the family packs |
| System | macOS 15+ | macOS 14+ | macOS 10.15+ | macOS 11+ | macOS 14.6+ | macOS 14.6+ |
| Interface languages | 7: English, Chinese (Simplified), French, German, Italian, Polish, Spanish | English, German, French, Japanese | Not stated | English, French | English, Italian, Spanish | Not stated |

"Paid feature" means that the free version of the product does not include it. In Egron these are more than one profile,
switching profiles by network, blocklists other than the built-in one, application groups, rules on a schedule, importing, exporting and subscribing
to rules, and exporting traffic. Building Egron from source unlocks them. What the free mode of TripMode leaves out is read
from a release note of 2021, the last page found that says it.

## Filtering and rules

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blocks per application on macOS | Yes | Yes | Yes | Yes | Yes, firewall build | Yes | No, `pf` cannot match a process | No, `pf` rules cover the whole Mac |
| Incoming connections | Yes | Yes | Yes | No, outgoing only | Yes | Yes | No, its macOS rules block outgoing traffic | No, its rules are made for outgoing connections |
| Holds a new connection and asks | Yes; denied after 2 minutes without an answer, or as you choose | Yes; denied after 2 minutes without an answer | Yes | Yes | Yes; allowed after 60 seconds without an answer | Yes | Linux only | Only lookups sent to its DNS proxy |
| Unknown connections while the app is closed | Allowed, or blocked if you choose | Allowed, or blocked if you choose | Blocked during a macOS update; otherwise not stated | Allowed, with a rule made to review later | Allowed | Allowed, or blocked if you choose | Does not ask on macOS | Does not ask about connections; its DNS proxy allows the lookups it would ask about, or refuses them in its Silent Deny mode |
| Rules by country | Yes | Yes | No | No | No | No | Only an alert rule that then blocks the address it saw | No |
| Temporary rules | Yes | Yes | Yes | Yes | Yes | Yes | No; an answer for one connection on Linux only | No way to make one in 0.2.4; its alert offers once or permanent |
| Profiles that switch by themselves | By network (Wi-Fi name, or subnet and router), Ethernet, phone hotspot, VPN state, schedule, the day's data or during calls | By Wi-Fi name or Ethernet (paid feature) | By network (Wi-Fi, Ethernet or VPN) | No, switched by hand | By network (router) | By network | By network (Wi-Fi name or router) | No, only Default is enforced |
| Blocklists | Yes | A built-in tracker list; others by subscription or import (paid feature) | Yes | One block list and one allow list per profile | Names through its DNS proxy, addresses from feeds through `pf`, both with Enforcement on (off by default) | Yes, for every application or browsers only | Names through its DNS proxy, address and domain feeds | Built-in lists, through its experimental DNS proxy |
| Blocklists follow DNS aliases (CNAME) | Yes, by choice (off by default) | No | Not stated | No | Yes, in its DNS proxy, with Enforcement on | No | No | No |
| Rules in a top to bottom order, as on network firewalls | Optional | No, the most specific wins | No, by precedence | No, the most specific wins | By priority number | No, by precedence | Not stated | By priority number |
| Subscribed rule groups | Yes, Deny rules and lists only | Yes (paid feature) | Yes | No, only its lists | No | Yes | Not stated | No |
| Imports `.lsrules` | Rules and lists, also LuLu and OpenSnitch rules | Yes, also LuLu rules (paid feature) | Own format | No, its own format | No, its own format | Yes, and exports it | Not stated; host, domain and IP lists, Sigma rules for alerts | No, import is not implemented |
| Data or speed limits per application | Daily data limit that warns, then blocks; speed limit for TCP and QUIC, other UDP by choice | No | Not stated | No | No | A warning about daily data, nothing is blocked | Linux only, per destination | Not stated |
| Rules for a program and everything it starts | Yes | No | Helpers that connect on its behalf | Yes | No | Helpers in the application's own bundle, and WebKit | Not stated | Not stated |
| Sends an application through a chosen route | Interface, SOCKS5 or HTTP proxy (TCP only), or another server | No | Not stated | No | No | Not stated | Not stated | Not stated |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| Blocks per application on macOS | Yes | Yes | Yes, whole applications | Yes, whole applications, while turned on (paid feature) | Yes | No, `pf` rules cover the whole Mac |
| Incoming connections | Yes | Yes | Shown in its list; blocking them is not stated | Not stated | Yes | Yes; outgoing filtering is a paid feature |
| Holds a new connection and asks | Yes; denied after 2 minutes without an answer, or as you choose | Yes, in its Ask mode; a new installation starts in Learn | No, no pop-ups | Not stated; new applications are blocked, or allowed by choice | Yes, for Ask rules | Not stated; it can notify when a chosen connection passes or is blocked |
| Unknown connections while the app is closed | Allowed, or blocked if you choose | In its Ask mode as for an alert without an answer (allowed at first), or as you choose; programs it cannot identify are blocked | Does not ask; its block list stays active | Not stated | Allowed, its filter is off once the app quits (help for Vallum 4) | Not stated |
| Rules by country | Yes | Yes | Not stated | Not stated | Not stated | Yes (paid feature) |
| Temporary rules | Yes | Yes | Not stated | Not stated | Yes | Not stated |
| Profiles that switch by themselves | By network (Wi-Fi name, or subnet and router), Ethernet, phone hotspot, VPN state, schedule, the day's data or during calls | By network (router), VPN server or Focus | Not stated | By network, phone hotspot or schedule (paid feature) | No, rules have Wi-Fi and interface conditions instead | Not stated; saved configurations switched by hand |
| Blocklists | Yes | Yes | Not stated | Not stated | Not stated; own groups of addresses and names. Ad blocking is a separate paid application | Subscribed blacklists (paid feature) |
| Blocklists follow DNS aliases (CNAME) | Yes, by choice (off by default) | Not stated | Not stated | Not stated | Not stated | Not stated |
| Rules in a top to bottom order, as on network firewalls | Optional | No, the most specific wins | Not stated | Not stated | Yes, last match or first "quick" one | Yes, the order of `pf`; own rulesets are a paid feature |
| Subscribed rule groups | Yes, Deny rules and lists only | Yes, Allow rules wait for your approval | Not stated | Not stated | Not stated | Not stated |
| Imports `.lsrules` | Rules and lists, also LuLu and OpenSnitch rules | Yes, and exports it; also LuLu rules, and Deny rules of OpenSnitch and Portmaster | Not stated | Not stated | Not stated | Not stated |
| Data or speed limits per application | Daily data limit that warns, then blocks; speed limit for TCP and QUIC, other UDP by choice | Daily data limit that warns, then can block; speed limit for TCP (QUIC falls back to TCP) | Not stated | Data limits that warn, then block, for all traffic (paid feature) | Bandwidth limits, in a separate application | Bandwidth limits by service or rule, not per application |
| Rules for a program and everything it starts | Yes | Not stated; a rule can name the helper a connection goes through | Yes, child processes of a blocked application | Not stated | Helpers that connect on its behalf | Not stated |
| Sends an application through a chosen route | Interface, SOCKS5 or HTTP proxy (TCP only), or another server | Not stated | Not stated | Not stated | Not stated | Not stated |

## Seeing and investigating

| | eNGF | Egron | Little Snitch | LuLu | FreeFirewall | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| World map | A globe or a flat map, offline, with replay | Yes | Yes | Not stated | Yes | Yes, by country of registration | Yes | Shown on macOS 14+, without geolocation in 0.2.4 |
| Traffic history | 12 months | 12 months | 12 months | No charts; blocked connections in the system log | 12 months by day, 14 days in detail | 30 days by the hour, weekly report | Timeline up to 60 minutes; 24 hours kept, adjustable | Five minute graph, the last 5,000 connections |
| Reputation lookups | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | No; shows the network owner | Not stated; shows the network owner | VirusTotal in the browser | No; shows the network owner, RDAP on a click | No; hints from downloaded blocklists | AbuseIPDB, OTX or VirusTotal with your key; threat feeds | Not stated |
| Known flaws (CVE) of the programs that connect | Python, Node.js, OpenSSL and curl on your Mac; any other program at NVD and OSV on a click | No | Not stated | No | No | Not stated | Not stated | Not stated |
| Warns about unusual behavior of programs | Beaconing, unusual uploads, port scans, new listening ports, keys in clear text and more | No | Not stated | No | No | Daily data use | Beaconing, uploads, port scans, keys in clear text and more | No |
| AI help | Explanation and a verdict, your provider or on device | No | Research Assistant, through the vendor's server and an outside AI provider (paid feature) | No | No | Not stated | Alert explanations from a local model | Not stated |
| Packet capture | Capture and analyzer | No | One program, to `.pcap`, from the command line | No | No | Export to `.pcap` | Capture and inspection, recent packets to `.pcap` | Not stated |
| Encrypted DNS | DoT, DoH, DoQ (see Limits) | DoH, DoT, DoQ | DoH, DoT, DoQ | No | DoH, through its DNS proxy | Not stated | DoH, through its DNS proxy | DoH, for programs you point at its experimental proxy |
| AI that stays on your Mac | Apple on device (macOS 26), Ollama, your own server | No | No, its assistant uses the vendor's server | No | No | Not stated | Ollama, or a model file of your own | Not stated |
| Manages the hosts file | Versions you switch | No | Not stated | No | No | Not stated | Only its own block entries | Not stated |
| Shortcuts app actions | Yes | No | Not stated | No | No | Yes | Not stated | Not stated |
| Uninstalls from the app | Yes | Yes | Yes | Yes | Yes | Removes its network filter; the application itself is not stated | Not stated | Removes its helper, the app through Homebrew |
| Lists the devices on your network | Yes, with a scan you start | No | Not stated | Not stated | No | Not stated | Yes, from the ARP table | Not stated |
| AI request shown before it is sent | Yes, unless you turn it off | No AI | Yes | No AI | No AI | Not stated | Not stated | Not stated |
| Server for AI apps (MCP) | Yes, off by default; every change waits for your click | No | Not stated | No | No | No | No; it checks the settings of the MCP servers you use | No |
| Command line | `engfctl`, in the app | `egron`, in the app | Yes | Only install, upgrade, uninstall and quit | `freefirewall`, in the app | `argus`, in the app | `wiretap` starts the server, the rest through its API | Not stated |
| Controls programs that capture packets (`/dev/bpf`) | Reports or blocks them (off by default) | No | Yes, by rules | No | No | Warns | Not stated | Not stated |
| Managed by an organization (MDM) | Mode, rules, settings lock | Not stated | Yes | Not stated | Not stated | Not stated | Not stated | Not stated |

Paid tools:

| | eNGF | Outbound | Radio Silence | TripMode | Vallum | Murus |
|---|---|---|---|---|---|---|
| World map | A globe or a flat map, offline, with replay | Yes, also a 3D globe | Not stated | Not stated | No map stated; shows the location of addresses | Not stated |
| Traffic history | 12 months | Charts up to 1 year, hourly totals without a limit; single connections up to 30 days | Not stated; shows connections in real time | Reports by session, day, week and month, per application (paid feature) | Not stated; shows current connections | `pf` log in a database; outgoing connections are a paid feature |
| Reputation lookups | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco, OpenHash | Not stated | Not stated | Not stated | Not stated | Not stated |
| Known flaws (CVE) of the programs that connect | Python, Node.js, OpenSSL and curl on your Mac; any other program at NVD and OSV on a click | Not stated | Not stated | Not stated | Not stated | Not stated |
| Warns about unusual behavior of programs | Beaconing, unusual uploads, port scans, new listening ports, keys in clear text and more | Unusual data use, new countries, new trackers | Not stated | Not stated | Not stated | New listening ports |
| AI help | Explanation and a verdict, your provider or on device | Explanation and an assistant, your provider, on device or a coding agent | Not stated | Not stated | Not stated | Not stated |
| Packet capture | Capture and analyzer | Prepares a Terminal command for one host, not by application | Not stated | Not stated | Not stated | Not stated |
| Encrypted DNS | DoT, DoH, DoQ (see Limits) | DoH and DoT through macOS; DoQ only through its proxy, which does not work on macOS 27 in 2.0.2 | Not stated | Not stated | Not stated | Not stated |
| AI that stays on your Mac | Apple on device (macOS 26), Ollama, your own server | Apple on device, a local server | Not stated | Not stated | Not stated | Not stated |
| Manages the hosts file | Versions you switch | Not stated | Not stated | Not stated | Not stated | Marked experimental when added in 2.0.1 |
| Shortcuts app actions | Yes | Yes | Not stated | Yes, also AppleScript | Not stated | Not stated |
| Uninstalls from the app | Yes | Yes | No, move to the Trash | Not stated; its support page says to move it to the Trash | No, move to the Trash | Not stated |
| Lists the devices on your network | Yes, with a scan you start | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI request shown before it is sent | Yes, unless you turn it off | Yes | No AI stated | No AI stated | No AI stated | No AI stated |
| Server for AI apps (MCP) | Yes, off by default; every change waits for your click | Yes; rule changes wait for your approval | Not stated | Not stated | Not stated | Not stated |
| Command line | `engfctl`, in the app | `outboundctl`, in the app | Not stated | Not stated | Not stated | Not stated |
| Controls programs that capture packets (`/dev/bpf`) | Reports or blocks them (off by default) | No | Not stated | Not stated | Not stated | Not stated |
| Managed by an organization (MDM) | Mode, rules, settings lock | Yes, also a signed rule feed | Not stated | Not stated | Not stated | Not stated |

## Functions eNGF does not have

| Product | Functions it describes that eNGF lacks |
|---|---|
| Little Snitch | Allow rules in subscribed rule groups (eNGF takes only Deny rules and lists); separate rule sets for each user of the Mac (an eNGF rule can be limited to one user) |
| LuLu | Protection against other programs stopping it (by choice, macOS 27); an allow list from a file or address that wins over rules; its interface in 13 languages; macOS 10.15 to 14 |
| Egron | A Lockdown that also stops Allow rules and the local network (that of eNGF keeps both); Allow rules in subscribed rule groups and exporting rules as `.lsrules` (both paid features); its interface in 12 languages; Apple Maps as the map |
| FreeFirewall | Blocking with `pf`, outside the application filter; its interface in Russian; macOS 13 and 14 |
| Argus | Ad blocking levels for browsers alone (eNGF offers ad lists of three strengths for the whole Mac); checking a page: it loads the page again and lists every server and what blocked it; one step undo for any change (eNGF undoes changes to rules and groups, the rest through its configuration history); Allow rules in subscribed rule groups; exporting rules as `.lsrules`; Control Center controls |
| Wiretap | Windows and Linux; reporting programs that hold keys and upload to an AI provider; running a program once without any network; an HTTP programming interface (eNGF has `engfctl` with JSON output); collecting events from several computers; its interface in 9 languages |
| PureFence | Blocking with `pf`, outside the application filter; macOS 13 and 14 |
| Outbound | A signed rule feed; Allow rules in subscribed rule groups that wait for approval; exporting rules as `.lsrules`; importing Portmaster rules; Focus filters; rules and applications in Spotlight; the telemetry settings developers document, ready to copy; its interface in Japanese; macOS 14 |
| Radio Silence | macOS 10.15 to 14 |
| TripMode | AppleScript; a private mode that stops recording domains; macOS 11 to 14 |
| Vallum | The Wi-Fi name as a condition of one rule (in eNGF a profile switches by it and turns rule groups on); macOS 14.6 |
| Murus | NAT and port forwarding, port knocking and blocking of password guessing (paid features); bandwidth limits by service; macOS 14.6 |

## Functions that set eNGF apart

- From an alert you can check the address at the services you set up, ask your own AI model for a verdict, and answer.
- Hosts file versions, switched from the app.
- The devices on your networks, with vendor, type and system, next to the connections to them.
- What AI models that run on this Mac, and the programs they started, were seen to exchange with the internet and the local network, with a switch that makes an ordinary Deny rule.
- Known flaws of the programs that connect or listen, next to rules that keep such a program to the servers it knows.
- Reports on new applications after 1, 3 or 7 days, with rules made from your choices.
- Programs that read passwords and keys, or encrypt many files, reported and, if you want, stopped (off by default, needs
  Full Disk Access).
- Capture, packet analysis and rules in the same app as the firewall.
- Reputation checks at services that offer free access, next to AI explanations.
- Nothing is looked up until you set it up or click; only the daily check for updates is on from the start. No account, no
  analytics, no vendor server.

## Current limits of eNGF

- The interface is translated into six languages, but no native speaker has read all of it yet. `engfctl`, exports and logs are in English.
- Not tested on a Mac with an Intel processor, although the app is built for it.
- eNGF is free for any use, but two of the services it can ask are not: VirusTotal does not allow its free API in
  commercial products or in business workflows that add no new files, and Shodan sells commercial use of InternetDB.
- A program that closes its half of a TCP DNS lookup early gets no answer with DNS Protection on (a macOS limit).
- Speed limits cover TCP and QUIC. Other UDP, such as calls and games, is slowed only when you choose it.
- A daily data limit counts only while the app runs; a block already set holds without it.
- Blocklists follow DNS aliases only for lookups eNGF sees. DNS over HTTPS inside a browser is not seen.
- With unknown connections blocked while eNGF is closed, programs without a rule stay offline until it opens.
- Encrypted rule sync needs macOS 26.

Outbound's own comparison pages were written by its developer; facts about the other tools above come from their makers' pages.

Found a mistake? Fix the row and link the page that says so.
