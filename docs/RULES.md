# Rule evaluation

`RuleEngine` (ENGFCore/Engine/RuleEngine.swift) is deterministic: no I/O, no clock reads (time is a parameter), no randomness.
By default the order of rules in a list never matters (sections 2 and 3); section 2a describes the optional top to bottom
evaluation.

## 1. Which rules apply
A rule is considered only if all of these hold (and, for a rule with schedules, section 1a):
1. the rule is enabled and its group is enabled, and it is not in a switched off separator of All Rules
   (`AppModel.enforcedRules`: the app hands such rules, and blocklists, to the engine as turned off), and it is for this
   Mac: a rule or group with `machineID` set is for that installation only (`AppSettings.ruleSyncID`) and reaches the engine
   switched off on every other Mac, so it is still listed and still counts in the numbering there;
   The same goes for a rule that names an application, host or port group made for another Mac, and a blocklist made
   for another Mac is handed to the engine as off. A profile made for another Mac is never switched to (by hand, by network
   or by schedule) and is not offered in the menu bar;
2. its group is enabled in the **active profile** (no active profile = every enabled group applies);
3. it is not expired (`RuleLifetime.until(date)` in the past is skipped; `untilQuit` / `untilRestart` / `untilLogout` rules are removed by `AppModel`:
   an `untilQuit` rule ends when the app's last watched process exits, command-line tools included (`ProcessExitWatcher`));
   An `untilRestart` or `untilLogout` rule is removed when the app next starts and sees a new boot time or login
   session; until the app has started, the filter keeps enforcing the configuration it saved.
   An `untilLogout` rule is also removed when the app quits because of a logout, restart or shut down, and the app
   waits up to two seconds for the filter to take the change.
4. all of its conditions match: app (signature or path, app group, or Apple services), server (host, domain, CIDR/IP, network scope), port, protocol (QUIC counts as UDP), direction, interface, geographic scope (see section 8).
   A port condition is about the service: the server's port for an outgoing connection, this Mac's own port for an incoming
   one. An incoming connection whose local port is unknown matches no port condition.

**Open connections.** Rules are applied when a connection starts. Exceptions (`OpenFlowCut`): a Deny rule with a limited
lifetime or a schedule, just made, also asks the filter to end the open connections it now decides; so does a schedule opening
or closing (section 1a).

**Server names from TLS** (off by default). An allowed outgoing TCP connection to port 443 that has no name gets its first
record read for the name it announces (`ServerNameSniffer`). If rules or blocklists deny that name, the connection is dropped.
The program chooses the name, so it never allows or asks. A hello split over several records, QUIC and Encrypted Client Hello
are not read.

**Run by** (`RuleCondition.owner`): only processes of one user, or of the system (user ids below 500). **Only verified
developers** (`verifiedOnly`): only Apple or Developer ID signatures that validate; a development certificate does not count.
Both make a rule more specific. Where the user of a process is not known (monitoring without the filter), owner rules do not
apply.

**Started by** (`RuleCondition.via`): the rule applies only to programs that macOS holds another application responsible for,
for example `curl` run in Terminal (any app, started by Terminal). The starter is checked like the app: the running code's
signature or pinned path. The filter asks macOS only while such a rule exists, through a lookup that is not public: if it is
gone or answers nothing, these rules do not apply (an Allow stops allowing, a Deny stops denying). Whatever can make that
application start a program (a script run in Terminal, AppleScript) gets the same treatment, so an Allow of this kind is broad.
A rule with it is more specific than the same rule without it. Alerts do not create such rules.

App by signature: the bundle identifier must match **and** the running code's signature must validate and belong to the rule's
team. A rule without a team is for Apple's own software (Apple platform code has no team identifier), so it needs Apple's signature;
another developer's app claiming `com.apple.Safari` does not inherit Safari's rules. The filter checks the running process named by
the flow's audit token, not the file now at its path.

App by path: a rule made for a program identified by its path (tools without a Developer ID, such as Homebrew builds) is pinned to
that program's code directory hash (`AppRef.pinnedHash`), taken from the kernel for the process that connected. A different
program at the same path (replaced, rebuilt or updated) does not match; the connection then falls to the next rule or the mode, and
the verdict says the program changed. Allowing it from an alert moves the rule to the new build; Tidy Up lists such rules with
**Update Rule**. A rule with **Allow updates at this path** has no pin and matches whatever is at the path, which is how rules made
before pinning behave. Application group members are never pinned.
**Any version** (`VersionedPath`): for programs whose folders carry the version, such as `Cellar/node/22.1.0/bin/node`.
The rule's path has `*` for each version folder and no pin. `*` stands only for a folder named like a version (`22.1.0`,
`v20.3.1`, `3.13.1_1`), or for a file name that is nothing but a full version (`claude/versions/2.1.341`), and for
exactly one part of the path. It trusts whatever is put at such a
path, so it is only ever chosen by hand, and a path alone never opens anything: an **Allow** rule matches only a program
whose signature validates and names the developer team the rule was made for. For a program without one (ad hoc or
unsigned, such as Homebrew builds) **Any version** can only **Deny** or **Ask**, which hold for whatever is at such a path.

**Helpers** (`Rule.coversHelpers`, **Include helpers and programs it starts**): the rule also applies to the tools inside
the application's bundle and to the programs macOS holds it responsible for. **Deny** and **Ask** reach all of them.
**Allow** reaches only those with a valid signature of the same developer team (for Apple's software, which names no team,
only Apple tools inside its bundle). With **Settings > Protection > Rules that include helpers allow: Everything it
starts**, Allow also reaches any program the application itself started; lying inside a bundle proves nothing, so there
the signature is still needed. A rule for the program itself wins over one it inherits at the same specificity.

**VPN kill switch.** Checked before any rule decides, for connections that leave through anything but a VPN tunnel
(not concerned: the Mac itself, the subnet of a physical interface, link-local, multicast and broadcast addresses; a
private address elsewhere, such as a company network behind the VPN, is concerned):

* A matching rule with **Only through VPN** (`vpn: required`) denies the connection, whatever other rules say.
* With **Settings > Protection > Block connections outside a VPN**, every connection is denied unless an **Allow** rule
  marked **Allowed without VPN** (`vpn: exempt`) matches it, such as one for the VPN program itself. A matched exempt
  rule only lifts the switch; the usual precedence still decides.

The filter applies both with the app closed. Pause and turning the filter off lift them. A tunnel is any `utun`, `ipsec`,
`ppp`, `tun` or `tap` interface, so another tunnel (iCloud Private Relay, a mesh network) counts as well.

Name lookups are connections too. With a DNS server outside the local subnet, the switch for the whole Mac also stops
`mDNSResponder`, so no name resolves until the tunnel is up, and a VPN set up by host name cannot connect. An Allow rule
marked **Allowed without VPN** for `/usr/sbin/mDNSResponder`, to that server on port 53, lets it.

A universal file has one hash per architecture. A rule made from a file is pinned to the one that runs on this Mac (plain `arm64e`
rather than `arm64e.x1`), and Tidy Up reports a change only when the pin is none of the file's hashes.

Host names: the name a process connects by, and answers it gets from its own DNS server, are claims. Only the system resolver's
answers are evidence (`HostAttribution`). When evidence contradicts a claim (the name resolved, but not to this address) or names the
address differently, the connection is judged both ways and the stricter verdict (deny, then ask, then allow) wins. A claim nothing
contradicts is used as is, so host rules keep working with encrypted system DNS.

Domain matching: `slack.com` matches `slack.com` and `a.b.slack.com`, never `notslack.com`. Names are lowercased, trailing dot ignored.
CIDR works for IPv4 and IPv6 (IPv4-mapped IPv6 is normalised to IPv4; v4 never matches a v6 range). Hostname-only requests cannot match address rules.

A **network scope** names addresses by their kind, on whatever network the Mac is: **Local Network** (loopback, link-local,
RFC 1918, unique-local, multicast and broadcast), **Multicast** (224.0.0.0/4, ff00::/8), **Broadcast** (255.255.255.255 only:
a subnet's own broadcast address is not recognised), **Bonjour** (224.0.0.251, ff02::fb) and **This Network** (on-link: an address inside
a subnet of a Wi-Fi or Ethernet interface of this Mac, or a link-local address that arrived on one; never multicast, broadcast, loopback,
and nothing behind a router, VPN, bridge, AWDL or similar interface, so a private address from another site does not match). It needs
an address, like CIDR. This Network is decided from the connection, not from the address alone. A build before it existed keeps such a
rule as an unsupported server that matches nothing.

## 1a. Schedules
A rule, a separator of All Rules and an application group may each name a schedule (days and times, Objects > Schedules).

A rule's own schedule works in one of two ways. With an action **during the schedule** (`Rule.scheduledAction`, the default
when a schedule is chosen) the rule always applies: while the schedule is open it has that action, in every respect including
ties, and otherwise its own action. A schedule that no longer exists leaves its own action. Without one the rule applies only
while the schedule is open. The separator's and the group's schedules only limit when a rule applies.

A rule applies only while **every** limiting schedule is open: its own, its separator's, and, for a rule about an application group,
the group's. A blocklist in a separator with a schedule blocks only while that is open. A schedule that no longer exists is never
open; the app refuses to delete a schedule that rules, separators or groups use.

A schedule only decides whether a rule applies: it does not change which of the applicable rules wins. The engine reads the clock
it is given, so the filter keeps the hours with the app closed, in the Mac's current time zone. When a schedule opens or closes
and a connection already open goes from allowed to denied, the filter ends it (it looks every 5 seconds). One that would now be
asked about stays open.

Rules with a schedule, of either kind, are left out of Tidy Up's redundant and never reached findings, both as the rule found and as the rule
covering another. DNS sinkholing leaves scheduled blocks to the filter.

## 2. Which applicable rule wins (first difference decides)
0. **Priority.** A priority rule (`Rule.isPriority`) beats every rule that is not one, and every blocklist entry. Between priority
   rules the steps below apply. Alerts never create priority rules; **Allow** in What Was Blocked makes one only when an ordinary
   rule would still lose.
1. **Specificity**, more specific beats broader. Compared lexicographically in this order:
   server (host or single IP > domain, more labels first > CIDR, longer prefix first > any; a network scope ranks among ranges, Local Network below every written range, then This Network, Multicast, Broadcast, Bonjour),
   then port (single > range > any), then application (specific app > app group or Apple services > any app),
   then the number of non-wildcard protocol / direction / interface conditions.
2. **User rule beats blocklist** at equal specificity (see below).
3. **Deny beats ask beats allow.**
4. Newest `createdAt`, then rule id (total order).

A rule may name a **host group**: addresses, subnets (CIDR), ranges (`first-last`), host names (that name only) and `*.domain` entries. It applies
when any entry matches and ranks as the same rule written for the narrowest entry that did. A missing group matches nothing.

A rule may name a **port group**: ports (`443`), ranges (`8000-8100`) and service names from the catalog (`https`, every port of that name),
each optionally for one protocol (`tcp:443`, `443/udp`). The engine reads the rule as one rule per entry, all with the rule's id, so each entry
ranks as a single port or a port range would. An entry for another protocol than the rule's own is left out, and a missing group matches nothing.

## 2a. Top to bottom (optional)
With **Rule Evaluation: Top to Bottom** the configuration carries an order of rule and blocklist ids
(`Configuration.order`) and section 2 does not apply: of the applicable rules and blocklists, the highest in the order
decides. Priority has no effect. Section 1, the blocklist matching of section 3, lockdown, pause and what happens when
nothing matches are unchanged. An id missing from the order comes after all listed ones.

Switching it on starts from `RuleEngine.precedenceOrder`, which reads top to bottom as precedence decides, except that
each blocklist takes one place. The rows of one separator are kept together. A new rule goes above the first rule or
blocklist that would otherwise match everything it matches; automatic blocks and priority rules go to the top.

A separator or rule group with **Keep at Bottom** stays after everything that is not kept there, whatever is added,
approved or moved; a group only with its rules that are in no separator.

A rules export carries the order (blocklists by id, else by name) and the separators, and is then written as format
version 2 so that a reader which would ignore them refuses it. Replacing takes the file's evaluation and separators;
merging keeps the current evaluation, and top to bottom keeps the file's sequence among the imported rules.

## 2b. Extras and rules that only continue
Allow, Deny and Ask end the evaluation. A **Continue** rule (`RuleAction.pass`) decides nothing: it never beats,
covers or shadows another rule. Any rule may carry `RuleExtras`: add the server to a host group (the address for
incoming connections), add the application to an application group, show a notification, start a packet capture.
They run for the deciding rule and for every matching Continue rule (top to bottom: those above the decision).
**eNGF runs them, not the filter**, so only while the app is open and only for connections it is told about. A capture
needs an administrator password each time and starts after the connection did.

## 3. Blocklists
Entries of enabled blocklists (enabled in the active profile) act like deny rules with any app and any port,
at the specificity of the entry (`host`/IP = host rank, `*.domain` = domain rank, CIDR = CIDR rank). Consequences:
* a user rule of equal specificity wins whether allow or deny, which is how "exceptions" to a list work
  (`Allow Safari → cdn.adserver.example` beats `*.adserver.example`);
* a broader user rule loses (`Allow Safari → any server` does not override a blocklisted domain), unless it is a priority rule.
`*.example.com` matches `example.com` and every subdomain.
Outgoing connections are matched by name and address. Incoming connections are matched by address only (IP and CIDR entries,
and URL entries that name an address): the caller's name is whatever its own DNS says.

The built-in Known Trackers list (`TrackerCatalog.listID`) and subscribed lists are ordinary blocklists here. The
Trackers report's per-app switch adds ordinary deny rules (`App → any server in tracker domain`, outgoing) to the
"Blocked Trackers" group (`AppModel.blockedTrackersGroupID`). Being app-specific, they beat the same entry on a
blocklist and an any-app exception for the same domain. A host exception (what "Allow Exception" creates) is more
specific than the domain, so it still lets that one host through, and a priority rule beats them.

The Services screen adds deny rules (any app → a service's domain or host, and the service's installed app → any
server, outgoing) to the "Blocked Services" group (`ServiceCatalog.groupID`), with stable identifiers. They are ordinary
rules: because the server is compared first, they beat an app's `→ any server` allow, while an allow rule naming one of
the service's hosts for one app still wins. The screen counts such rules.

## 4. Apple Services
`AppMatcher.appleServices` matches macOS background services (`AppleServices.contains`, ENGFCore/Models/AppleServices.swift):
the code signature validates as Apple system software (`CodeSigning.Kind.appleSystem`) **and** the executable is under
`/usr/libexec`, `/usr/sbin`, `/System/Library` or `/Library/Apple` (also inside the OS cryptex). Excluded even when Apple signed:
anything in an `Applications` folder (Safari, Mail, Messages, their widgets), `/usr/bin`, `/bin` and `/sbin` tools (`curl`, `ssh`,
interpreters), Safari's cryptex (`Cryptexes/App`), WebKit's networking process (it carries web traffic for every app),
`nsurlsessiond` (it runs background transfers for any app) and `/Library/Developer` (Simulator runtimes). An ad hoc or unsigned binary at a system path never matches.

The matcher covers any server, so no built-in rule uses it; it is there for rules a user writes.

New installs get two built-in groups, enabled in every profile, with outgoing Allow rules:
- **Apple Services** (`AppleServices.groupID`): any app → `apple`, `apple-cloudkit.com`, `apple-mapkit.com`, `apple.com`,
  `apple.news`, `cdn-apple.com`, `mzstatic.com`; and `/usr/sbin/mDNSResponder` → any server on port 53.
- **Apple iCloud** (`AppleServices.iCloudGroupID`): any app → `icloud.com`, `icloud-content.com` on port 443.

They are ordinary groups and rules: they can be turned off, deleted or edited. Existing users without them are asked once
(`StoreKey.appleServicesOffered`); a load that failed never counts as a new install. Earlier versions shipped one rule,
`Allow Apple services → any server`. If it is still switched on and unchanged, it is replaced at start by the rules above
(a group already named "Apple iCloud" is reused). A priority rule, or a more specific rule, overrides these as usual.

## Tools inside application bundles
A program under `Contents/Developer` or `Contents/Resources` of a bundle, outside any nested bundle (for example
`git-remote-http` in `Xcode.app`), is an application of its own, identified by its code signing identifier, or by path
when its signature does not verify. `AppIdentity.containerBundleID` names the bundle: Allow rules for that application
do not cover the tool, Deny and Ask rules do.

A rule created from an alert for one port also names the protocol (TCP or UDP). The alert shows the application macOS
holds responsible for the process ("iTerm via git-remote-http"); it is information only and rules never match on it.

## Scripts of an interpreter

A rule for one application can also name a script (`python3 running job.py`). It applies when the interpreter was
started as `interpreter script ...` (`java -jar file` for Java), with the script given by that path once links are
resolved. Options that only change how the script runs may come first (Python `-u`, `-B`, `-I` and the like, shell
`-e`, `-u`, `-x`, `-f`, Node `--no-warnings` and the like). After any other option eNGF does not guess which argument
is the script, so such a rule does not apply. A Python module (`-m`) is not a script here: Python looks for it in the
current folder first, so its name says nothing about what runs.

Deny and Ask go by the path. Allow also needs the script unchanged: the same contents (SHA-256). macOS does not let
the filter read Desktop, Documents or Downloads, so there it compares the file's record instead (inode, size and
change time). A change of the record without a change of contents, such as new permissions or attributes, asks again.

This narrows what a rule for an interpreter covers; it is not a barrier against hostile code. The arguments are read
from the process, which can rewrite them, and the environment can make an unchanged script load other code.

## 5. Pause
While protection is paused (`FilterPause` in the configuration), every connection is allowed with `Verdict.Source.paused` and still
logged. The filter switch comes first; the pause comes before rules and blocklists. A timed pause ends at its time in the extension
even when the app is not running; a pause until restart ends when `kern.boottime` changes.

## 6. No match
Outgoing: the operating mode decides (Alert = ask, Silent Allow = allow, Silent Deny = deny).
Incoming: allowed when it comes from the local network and the active profile trusts it (`Profile.trustsLocalNetwork`, set in
the profile; when not set, the setting "Allow incoming connections from the local network" decides)
(`Verdict.Source.localNetworkIncoming`), else the active profile's incoming default (allow if there is no profile).
Filter switched off: everything is allowed, `Verdict.Source.filterDisabled`.

The built-in **Local Network Discovery** group holds six rules for incoming traffic from the local network only. Four Allow rules, each for one Apple program with a
verified signature: `mDNSResponder` on UDP port 5353, `rapportd` (Continuity) on TCP, any port it picks, and `AirPlay Receiver`
on TCP ports 7000 and 5000. Two Deny rules for `netbiosd` on UDP ports 137 and 138 (NetBIOS), by path. They are the narrowest rules for that traffic, so they beat a catch-all Ask or Deny rule
(for example "BLOCK ALL") by the usual precedence. In top to bottom order it is placed above a catch-all rule like any new rule. It is created on a new install only, on in the profile, and
stays deleted when the user deletes it; an existing setup keeps what it has, because a rule that names an address range
outranks an older deny or ask rule for that traffic. Other discovery traffic (WinBox) and other accepted TCP
connections need rules of their own. Lockdown denies incoming connections that no rule allows, so these rules also apply there.

An **Ask** verdict is held for an alert, and allowed when no app is connected to ask. A rule with **Block unless I allow**
(`Rule.blocksUnlessAllowed`) is denied then instead, and also when its alert times out (whatever the setting for
unanswered alerts says), alerts are switched off or too many are waiting. Only the user's own Allow lets it through.

## 7. Verdict
`Verdict { action, source (.rule / .blocklist / .modeDefault / .incomingDefault / .oneTimeDecision / .filterDisabled / .paused), reason }`.
`reason` is human readable, e.g. `Allow Slack → any server in slack.com`.

## 8. Geographic scope (geo)
`RuleCondition.geo` restricts a rule to remote addresses whose country (ISO 3166-1 alpha-2) is in `GeoMatcher.countries`
(or not in `GeoMatcher.except`; `.any` skips the check). A rule with a geo condition is *more specific* than one without
(geo counts among the non-wildcard extras in section 2's specificity order), so `Allow Slack → any server in RU` cannot
leak to non-Russian addresses while `Allow any app → any server` still wins elsewhere.

The filter extension and the app evaluate the condition with the same offline country database (DB-IP Country
Lite or the user's own): the app hands it to the extension over XPC and the extension keeps its own copy, so rules
apply with the app closed. Local network addresses have no country, so neither form of the condition catches them.
Until the extension has received a database, a geo condition matches nothing. Nothing is sent to a third party to
evaluate a rule.

Countries are picked from a list in the rule editor; the engine does not silently
normalize or drop them.

## Note on the design artboards
The Rules artboard says an app-specific allow for a domain "would still be overridden" by an any-app deny at equal specificity.
With the order above an app-specific rule is *more* specific, so it wins. The product spec was followed; artboard copy differs.

## Pasting rules as JSON

In a `.lsrules` file, `process` is the application and `via` a helper tool it starts. eNGF makes a rule for the tool, started by the
application; when the application cannot be read, the rule is skipped rather than widened to every use of the tool.

**Paste Rules** takes an eNGF export, a `.lsrules` rule file, or a short form: one object or an array. The short form
has a field for everything the rule editor offers, and each rule is built and checked the way the editor does it.

```json
[
  {"action": "deny", "app": "/usr/bin/curl", "domain": "example.com", "port": 443},
  {"action": "allow", "address": "10.0.0.0/8", "port": "8000-8080", "protocol": "tcp", "lifetime": "1h"},
  {"action": "ask", "app": "com.apple.Safari", "network": "localNetwork", "runBy": "me", "notify": true}
]
```

Only `action` is required: `allow`, `deny`, `ask` or `continue`. A field left out is what the editor shows for a new
rule. Groups, host groups, port groups and schedules are named as in eNGF and must already exist.

| Editor tab | Field | Values |
|------------|-------|--------|
| Action | `blockUnlessAllowed` | `true`, for a rule that asks |
| Action | `lifetime` | `forever`, `untilQuit`, `untilLogout`, `untilRestart`, `1m`, `5m`, `10m`, `15m`, `30m`, `1h`, `2h`, `24h`, `1w`, `30d` |
| Action | `until` | `2030-01-31 18:00` or ISO 8601, in place of `lifetime` |
| Action | `schedule`, `duringSchedule` | schedule name; `allow`, `deny` or `ask`, left out to apply the rule only then |
| Action | `enabled`, `priority` | `true`, `false`; `priority` not while rules are read top to bottom |
| Application | `app`, `appGroup`, `appleServices` | at most one: path or bundle identifier, group name, `true` |
| Application | `identifyBy`, `anyVersion`, `allowUpdates` | `signature` or `path`; `true`; `true` |
| Application | `includeHelpers`, `verifiedDevelopersOnly` | `true` |
| Application | `runBy` | `me`, `system` or a user id |
| Application | `script`, `startedBy` | script path; path or bundle identifier |
| Connection | `direction` | `outgoing`, `incoming`, `both` |
| Connection | `domain`, `host`, `address`, `network`, `hostGroup` | at most one; `network` is `localNetwork`, `onLink`, `multicast`, `broadcast` or `bonjour` |
| Connection | `port`, `portGroup` | `443` or `"8000-8080"`; group name |
| Connection | `protocol` | `tcp`, `udp`, `icmp`, `any` |
| Connection | `vpn` | `required`, `exempt` (Allow only) |
| Connection | `interface`, `interfaceName` | `wifi`, `ethernet`, `vpn`, `loopback`, `other`; a name such as `en0` |
| Location | `countries`, `exceptCountries` | list of country codes |
| Details | `group` | rule group name, left out for the group on screen |
| Details | `onlyThisMac`, `notify`, `capture` | `true` |
| Details | `addServerTo`, `addApplicationTo` | host group name, application group name |
| Details | `name`, `notes` | text |

An unknown field, an unreadable value or a field that would change nothing refuses the whole paste. A rule its group
already holds is not added twice.
