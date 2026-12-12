# eNGF compared with other tools


What eNGF and other network monitors and firewalls can do, function by function.

**Read this first.** The facts about other products come from their own websites, READMEs and documentation, read on
8 December 2026 (PureFence on 10 December; the rows on uninstalling and on network devices on 12 December). None of them was installed or tested for this page. "Not stated" means the pages read did not say,
not that the feature is missing. Products change quickly: check the source before relying on a row. This page was
written by the eNGF project, so read it with that bias in mind.

| Product | Version read | Source |
|---|---|---|
| eNGF | 0.1.3 | this page |
| [Egron](https://github.com/Azzurriii/egron) | 1.6.0 | README, `main` branch, issues |
| [Little Snitch](https://obdev.at/products/littlesnitch/index.html) | 7 (7 December 2026) | product, order and release notes pages, help |
| [LuLu](https://objective-see.org/products/lulu.html) | 4.6.0 | product page, README |
| [FreeSnitch](https://github.com/isaaclins/freesnitch) | 1.5.0 is the latest release; its README describes 1.1.0 | README |
| [Argus](https://github.com/ceesco53/Argus) | 1.1.6 | README, FEATURES, LIMITATIONS |
| [Wiretap](https://github.com/aixisstudio/Wiretap) | 1.10.1 | README, COMPARISON, FIREWALL |
| [PureFence](https://github.com/momenbasel/purefence) | 0.2.4 (10 December 2026) | README |

### Basics

| | eNGF | Egron | Little Snitch | LuLu | FreeSnitch | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Source | AGPL-3.0 | AGPL-3.0 | Commercial | GPL-3.0 | MIT | MIT | AGPL-3.0 | MIT |
| Price | Free, donations | Free, one time Pro | Paid, 30 day trial | Free | Free | Free | Free | Free |
| System | macOS 15+ | macOS 15+ | macOS 15.4+ | macOS 10.15+ | macOS 13+ | macOS 15+ | macOS, Windows, Linux | macOS 13+ |

Egron Pro gates more than one profile, blocklists, application groups and rule import and export. Building Egron from
source unlocks them.

### Filtering and rules

| | eNGF | Egron | Little Snitch | LuLu | FreeSnitch | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| Blocks per application on macOS | Yes | Yes | Yes | Yes | Yes, firewall build | Yes | No, `pf` cannot match a process | No, `pf` rules cover the whole Mac |
| Incoming connections | Yes | Yes | Yes | No, outgoing only | Yes | Yes | Not stated | Not stated |
| Holds a new connection and asks | Yes | Yes | Yes | Yes | Yes | Yes | Linux only | Only lookups sent to its DNS proxy |
| Rules by country | Yes | No ([#82](https://github.com/Azzurriii/egron/issues/82)) | No such condition in its help | Not stated | Not stated | Not stated | Not stated | Not stated |
| Temporary rules | Yes | Yes | Yes | Yes | Yes, not from the 1.1.0 alert | Yes | Not stated | Listed in its rules manager; its alert offers once or permanent |
| Profiles that switch by themselves | By network (subnet and router) or schedule | By Wi-Fi (Pro) | By network | No, switched by hand | By network | By network | By Wi-Fi | No, only Default is enforced |
| Blocklists | Yes | Pro | Yes | Yes | Yes, through its DNS proxy | Yes | Tracker and threat lists | Yes, through its experimental DNS proxy |
| Rules in a top to bottom order, as on network firewalls | Optional | No | No, by precedence | Not stated | By priority number | Not stated | Not stated | By priority number |
| Subscribed rule groups | No, blocklists only | No | Yes | Not stated | Not stated | Not stated | Not stated | Not stated |
| Imports `.lsrules` | Rules and lists | No | Own format | Not stated | Not stated | Blocklists | Not stated | No, import is not implemented |

### Seeing and investigating

| | eNGF | Egron | Little Snitch | LuLu | FreeSnitch | Argus | Wiretap | PureFence |
|---|---|---|---|---|---|---|---|---|
| World map | Yes | Yes | Yes | Not stated | Yes | Yes | Yes | Shown, without geolocation in 0.2.4 |
| Traffic history | 12 months | 12 months | 12 months | Not stated | Yes | Charts and weekly report | Timeline up to 60 minutes | Five minute graph |
| Reputation lookups | AbuseIPDB, OTX, VirusTotal, OpenCTI, Shodan, Censys, urlscan.io, Tranco | No | Not stated | VirusTotal in the browser | Owner lookup (RDAP) | Not stated | Threat feeds, your keys | Not stated |
| AI help | Explanation and a verdict, your provider or on device | No | Research Assistant, through the vendor's server | Not stated | Not stated | Not stated | Not stated | Not stated |
| Packet capture | Capture and analyzer | No | Capture to `.pcap` | Not stated | Not stated | Export to `.pcap` | Capture and inspection | Not stated |
| Encrypted DNS | DoT, DoH (see Limits) | Planned | DoH, DoT, DoQ | Not stated | DoH | Not stated | DoH | DoH, in the experimental proxy |
| AI that stays on your Mac | Apple on device, Ollama, your own server | No | No, its assistant uses the vendor's server | Not stated | Not stated | Not stated | Not stated | Not stated |
| Manages the hosts file | Versions you switch | No | Not stated | Not stated | Not stated | Not stated | Only its own block entries | Not stated |
| Shortcuts app actions | Yes | No | Not stated | Not stated | Not stated | Yes | Not stated | Not stated |
| Uninstalls from the app | Yes | Yes | Yes | Yes | Yes | Not stated | Not stated | Removes its helper, the app through Homebrew |
| Lists the devices on your network | Yes, with a scan you start | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| AI request shown before it is sent | Yes | No AI | Not stated | Not stated | Not stated | Not stated | Not stated | Not stated |
| Command line | `engfctl`, not in the app bundle | No | Yes | Not stated | Yes | Yes | Daemon and API | Not stated |

### Functions eNGF does not have

| Product | Functions it describes that eNGF lacks |
|---|---|
| Little Snitch | Rule groups subscribed from a server; DNS over QUIC, a DNS log and success counts per resolver; hiding connections; control of packet capture devices (BPF); several users; profile switching and log streaming from the command line |
| LuLu | Regular expressions for the server of a rule |
| Egron | Nothing found: eNGF started from it |
| FreeSnitch | `pf` blocking of addresses for every program; a command line for most of the app; translations |
| Argus | Deciding quietly during calls; checking why a page breaks; ad blocking levels for browsers; widgets; undo for any change |
| Wiretap | Windows and Linux; relating traffic to whether anyone was at the keyboard; watching startup items and secrets leaving the machine; SIEM formats and a programming interface |
| PureFence | `pf` blocking of addresses for every program; macOS 13 and 14; its README in five more languages |

### Functions that set eNGF apart

- From an alert you can check the address at the services you set up, ask your own AI model for a verdict, and answer.
- Rules by country, enforced by the filter.
- Optional top to bottom rule evaluation, the way network firewalls work.
- Hosts file versions, switched from the app.
- The devices on your networks, with vendor, type and system, next to the connections to them.
- You see what goes to an AI model before it is sent.
- AI explanations that can stay on your Mac, and risk checks at services that offer free access.
- Capture, packet analysis and rules in the same app as the firewall.
- Every lookup is off until you set it up: no account, no analytics, no vendor server.

### Current limits of eNGF

- English only.
- A program that closes its half of a TCP DNS lookup early gets no answer with DNS Protection on (a macOS limit).
