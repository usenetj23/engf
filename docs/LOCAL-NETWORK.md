# Local network and untrusted networks

Status: phase 1 implemented, the rest is a plan. Written 2026-12-11 after analysing a day of connection logs and the rules of a second Mac, then revised after an independent review that read the code.

## Problem

1. The setting "Allow incoming connections from the local network" (`AppSettings.allowIncomingFromLocalNetwork`, default on) allows every incoming connection from "the local network" when no rule decides: any app, any port, TCP and UDP. A compromised host on the LAN reaches every service this Mac listens on (rapportd, AirPlay Receiver, Screen Sharing, SSH) without a prompt.
2. "Local" is wide. `ConnectionRequest.isFromLocalNetwork` is true for any private, link-local, multicast or broadcast address, including a private address from another site behind a router or VPN.
3. The setting is global. A home LAN, an office LAN and a station hotspot are treated alike. Profiles switch by Wi-Fi name and Ethernet but have no say over local traffic, and a new profile starts with `incomingDefault = allow`.
4. A catch-all Ask rule ("BLOCK ALL") outranks the default, so a user who runs one is asked about discovery noise (mDNS 5353, NetBIOS 137 and 138, WinBox 5678).

Log findings (174 incoming entries on the second Mac): 169 from private or link-local addresses, none from the Internet; 156 UDP on discovery ports; the rest accepted TCP connections of rapportd and AirPlay Receiver. Only 10 were answered by the user, the rest were rules made from those answers.

## What the review changed

Findings of the review, checked against the code, that changed this plan:

- A "Trusted Local Network" rule (any app, any port, server Local Network) would invert precedence. Specificity compares the server first (`Rules.swift`, `Specificity`): a network scope has rank 2, "any server" rank 0. The rule would beat a user's "Deny sshd" or "Ask Screen Sharing" for any server. The setting today applies only when no rule matches. So **Trusted stays a setting, evaluated after the rules**, never a rule.
- `ServerMatcher.network(.localNetwork)` already exists with the wide meaning. A second matcher with the same name would collide, and an unknown `NetworkScope` or matcher kind makes `Rules.swift` decoding throw. An older build then fails to decode the stored configuration (the filter extension starts empty and lets everything through while the app is closed) and rule sync skips the whole peer file. **No new matcher or scope in phase 1.** Any later one needs a release with tolerant decoding first.
- Link-local addresses do not identify an interface (the zone id is dropped), and AWDL, llw, bridge, feth and similar interfaces are not excluded from the local subnets. A stricter "on-link" definition must also check the interface kind (Wi-Fi or Ethernet).
- Deny as the incoming default silently breaks Continuity, AirDrop and Universal Control (no prompt for incoming without a rule), and mDNS answers to a multicast query come from a unicast peer address, so `RecentUDPPeers` does not see them as replies. Most users have one profile, "Default", which is the fallback: making the fallback deny hits every home network.
- `docs/RULES.md` said incoming without a rule is denied when there is no profile; the code allows. Corrected.

## Phase 1: implemented

A built-in **Local Network Discovery** group (`LocalDiscovery`), one rule: Apple's `/usr/sbin/mDNSResponder` with a verified signature may receive UDP on this Mac's port 5353 from the local network (existing `Local Network` scope).

- It is the narrowest rule for that traffic, so it beats a catch-all Ask or Deny rule without an engine special case. Tests: `LocalDiscoveryTests`.
- Created on a new install only (`bootstrapDefaults`, next to Apple Services), on in the profile, with fixed ids. Deleting the group keeps it deleted. An existing setup is left alone: a rule that names an address range (rank 2) outranks an older deny or ask rule for `any server` (rank 0), so adding it silently could override a user's own deny for mDNS. Existing users get it by importing a rule file that holds it. A profile created later that does not enable the group, for example one for public Wi-Fi, does not get it, but note that an enabled Allow rule also applies in Lockdown and beats a profile's `incomingDefault`.
- Hidden from "where a new rule goes" like the other built-in groups.
- Not covered on purpose: NetBIOS, WinBox, SSDP, rapportd, AirPlay and any accepted TCP connection. They need an explicit rule (app, port, address or a network object), so a new LAN host is still asked about.
- In top to bottom order a new rule is placed above what would take everything it matches (`EvaluationOrder.reconciled`), so the rule lands above a catch-all rule such as "BLOCK ALL"; `LocalDiscoveryTests` checks it. A rule of the user above it, such as a per-address deny, still wins, which is intended.

## Next phases

2. **Trusted as a profile setting.** Replace the global toggle by a per-profile choice (Local network: Discovery only / Trusted), evaluated after the rules like today. Trusted for the Home profile, Discovery only elsewhere. Migrate `allowIncomingFromLocalNetwork == true` to Discovery only for existing profiles and offer Trusted once for the profile of the current network. The offer is a sheet, not helper text under a control.
3. **On-link definition.** A scope that matches only subnets of Wi-Fi and Ethernet interfaces (not AWDL, llw, bridge, feth, VPN), no multicast or broadcast sources, link-local only on those interfaces. It needs a release that decodes unknown scopes without failing. Also set `onLocalSubnet` in `SystemObserverBackend` so monitoring mode agrees.
4. **Untrusted networks.** A new profile that is not the fallback starts with `incomingDefault = deny`. The existing fallback keeps its value (changing it would hit every home network). A "Public Wi-Fi" preset offers: no Discovery, incoming Deny, kill switch on. mDNS then neither announces this Mac nor answers; browsing Bonjour printers needs Discovery in that profile, which is the trade.
5. **Network fingerprint.** SSID alone is spoofable: someone broadcasts "Home" and a Mac that trusts the name enables Trusted. Store SSID plus gateway MAC when the user marks a network trusted; a name with another fingerprint falls back to the unknown-network profile and says so. The fingerprint stays on the Mac.

## Tests still to write with phases 2 to 5

A catch-all rule with `isPriority`; top to bottom order; an app specific Deny against Trusted; mDNS answer from a unicast peer; link-local through a non-LAN interface; decoding a file with an unknown scope in an older build.

## Open questions

- Phase 2: should "Trusted" be offered automatically for a profile bound to the user's own Wi-Fi, or only on request? Recommendation: on request, once.
- Should the Discovery rule be offered for multicast queries to other discovery protocols (SSDP 1900)? Not seen in the logs; left out.
