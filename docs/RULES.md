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
   A rule with a condition from a later version of eNGF is shown with a note and only holds back: what it would allow is not
   allowed, a Deny or Ask still applies. The filter does the same with what it is sent (`Rule.understood`,
   `Update::without_unknown_allows`). The condition stays in the saved rule;
2. its group is enabled in the **active profile** (no active profile = every enabled group applies);
3. it is not expired (`RuleLifetime.until(date)` in the past is skipped; `untilQuit` / `untilRestart` / `untilLogout` rules are removed by `AppModel`:
   an `untilQuit` rule ends when the app's last watched process exits, command-line tools included (`ProcessExitWatcher`));
   An `untilRestart` or `untilLogout` rule is removed when the app next starts and sees a new boot time or login
   session; until the app has started, the filter keeps enforcing the configuration it saved.
   An `untilLogout` rule is also removed when the app quits because of a logout, restart or shut down, and the app
   waits up to two seconds for the filter to take the change.
4. all of its conditions match: app (signature or path, app group, tag, developer, or Apple services), server (host, domain, CIDR/IP, network scope), port, protocol (QUIC counts as UDP), direction, interface, geographic scope (see section 8).
   A port condition is about the service: the server's port for an outgoing connection, this Mac's own port for an incoming
   one. An incoming connection whose local port is unknown matches no port condition.

**Open connections.** Rules are applied when a connection starts. Exceptions (`OpenFlowCut`): a Deny rule with a limited
lifetime or a schedule, just made, also asks the filter to end the open connections it now decides; so does a schedule opening
or closing (section 1a).

**Server names from TLS** (off by default). The first data of an allowed outgoing connection over TCP or UDP, to any port, is
read for the name it announces in TLS or QUIC (`ServerNameSniffer`, `QUICNameReader`). If rules or blocklists deny that name, the
connection is dropped. The program chooses the name, so it never allows or asks. A connection that has another name already, from a
lookup, is only dropped for what names servers: a blocklist, or a Deny for a host, a domain, an expression or a host group, and for the VPN
kill switch. A default
such as Silent Deny and a Deny for every server do not count then, because many services announce a sibling of the name they were
looked up by (Apple's push service does). So a program that is allowed one name can still announce another one that only a default
would block. Datagrams are never held: the ones before the name was read are gone. Not read: Encrypted Client Hello, TLS that starts
later in a connection (STARTTLS), and a hello spread over more than 32 looks at the data
(for QUIC 8 datagrams, and 8 packets in each).

**Run by** (`RuleCondition.owner`): only processes of one user, or of the system (user ids below 500). **Only verified
developers** (`verifiedOnly`): only Apple or Developer ID signatures that validate; a development certificate does not count.
Both make a rule more specific. Where the user of a process is not known (monitoring without the filter), owner rules do not
apply. The editor offers the people with an account on this Mac (id 500 and up, not hidden service accounts), besides Me and System.

**Only while** (`RuleCondition.whileInterface`): the rule applies only while Wi-Fi, Ethernet or a VPN is in use (or is not). The app and the filter each read this from the network path and rebuild their rules when it changes. Until the first reading the condition matches nothing, so the rule stays inert instead of guessing. It only narrows a rule: it does not change which rule wins, and a rule with it never hides another rule in the analysis.

**Started by** (`RuleCondition.via`): the rule applies only to programs that macOS holds another application responsible for,
for example `curl` run in Terminal (any app, started by Terminal). The starter is checked like the app: the running code's
signature or pinned path. The filter asks macOS only while such a rule exists, through a lookup that is not public: if it is
gone or answers nothing, these rules do not apply (an Allow stops allowing, a Deny stops denying). Whatever can make that
application start a program (a script run in Terminal, AppleScript) gets the same treatment, so an Allow of this kind is broad.
A rule with it is more specific than the same rule without it. Alerts do not create such rules. macOS is asked by process number.
When the process that opened the connection ended or ran another program before the answer was read, the connection is judged with
the starter and without it, and the stricter verdict counts: an Allow of this kind does not hold then, a Deny does.

**Also through other programs** (`RuleCondition.viaAnyDepth`, only with Started by): the rule also applies when the application
started the program through others, however many: `curl` run by a script that an agent runs. The application macOS holds
responsible still counts, as without the option. The filter reads the living parents from the kernel (parent pid and start
time, at most 16 steps, stopping before launchd) and checks each as running code, only while such a rule exists. The kernel
forgets a parent that ended and a program replaced by an exec; with **Process Tree** on (Settings, Protection), eNGF's Endpoint
Security extension tells the filter about those. The filter never waits for that: without the extension, or in the moment before
its message arrives, such a parent is missing, so an Allow does not match, and a Deny applies only through the programs that are
known. A program that ended is compared by its signature only when its file still has the code hash that ran; otherwise only
Apple's own programs, vouched for by the kernel, and a path without a hash can match. The option does not change how specific a rule is.
The **AI Agent** profile setup (`AgentProfile.rules`) uses it: per program, Allow rules to the chosen servers and to
loopback (for the program, and for what it starts, also through other programs), and a Deny to any server, which is less specific than every Allow. They are
ordinary rules, never priority ones, so a blocklist entry or a more specific user rule still wins; a broader Allow the user wrote
for every program also still applies to the agent.
The **Package Managers** profile setup (`ProfileTemplate.packageManagers`) makes the same rules for the package managers
chosen, with the registries of npm, PyPI, crates.io, Homebrew and Go ticked, so an install script they start cannot send
data elsewhere. Its gap: "Started by" names programs, never a script, and npm, pnpm and yarn run as `node` (pip as
`python3`), so choosing them limits everything that `node` or `python3` runs, an MCP server or a build tool included.
With Atomdrift's `hood` in front of them the registry sees `hood`, so choose `hood` too (the setup offers it when installed), and allow the Atomdrift hosts it needs.
What it also blocks, unless the server is added: dependencies fetched with git (a `git` source in Cargo, Go modules from
`github.com` or another host when `GOPROXY` is `direct`), Homebrew casks, which download from each vendor's own site, and
source builds that fetch from a project's site, mirrors or other registries (a private npm or PyPI index included).
**Contain This Agent** (`AgentContainment`) makes the same rules in one group named after the agent, with provider domains, ticked domains and optionally Local Network as the servers, and no Allow for a server the rules in force already deny. It uses no condition beyond these. Being ordinary, they never lift a blocklist entry or a more specific user rule, and a broader Allow the user wrote for every application still applies to the agent.

**Asked although a rule allows it.** The filter turns an Allow into a question, after all rules were applied, in three cases, the first two told by
the Endpoint Security extension. (1) The code of the running program stopped matching its signature (System Notices on): an Allow that comes
from a rule asks once per process; the user's Allow settles it for that process. (2) The program, or one that started it, read
passwords or keys of another program within the last ten minutes (Passwords and Keys on, with "Ask before a program that read
them connects"): every Allow asks, once per running program, kind of secret (such as SSH keys) and server; reading that kind again does not ask again. The program that started the reader is asked about again for each new reader. (3) The version of the program has a flaw used in attacks (Settings, Intelligence, "Ask about new servers of programs with a flaw used in attacks"): an Allow asks for each server the program was never let through to in the connection log, by name, or by address when the name is not known. A name the resolver does not back also needs the name or address it does know to be a known one; with encrypted DNS eNGF may not see that a name is false. A flaw that only "may apply" asks nothing. A program hidden from the log is asked about again after the filter restarts. Allow as the answer never makes a rule, Deny can. A Deny stays a Deny. Outgoing connections only, never loopback, not in
monitoring mode, and not while the app is closed: then the rule's Allow stands.

App by developer (**Developer** in the editor): every program whose signature validates and names that team identifier,
whatever its path or bundle identifier, later versions and new programs included. Apple's own software names no team, and
unsigned or ad hoc programs never match. It has no helpers option: a tool without the developer's signature is not theirs.

App by signature: the bundle identifier must match **and** the running code's signature must validate and belong to the rule's
team. A rule without a team is for Apple's own software (Apple platform code has no team identifier), so it needs Apple's signature;
another developer's app claiming `com.apple.Safari` does not inherit Safari's rules. The filter checks the running process named by
the flow's audit token, not the file now at its path. When macOS cannot check the process, the file counts only while it holds the
code that runs (hash and signature from one reading, in whichever slice), so a program cannot borrow a signature by putting another
program in its own place.

**Updated while it runs**: browsers replace their files every week and run on from the old code, which no file holds any more. eNGF
keeps each program as it was while its signature held (`KnownCode`), by the code hash and the path, with its signature and its
bundle's identifier, and goes by that while the kernel holds the process valid. Nothing of the bundle that is there now counts, since
it may be another application of the same developer. So nothing changes for a program eNGF saw before its update, as the one that
connects, as the one that started it, in the proxies and in monitoring only mode. The filter also writes the programs that run into
a sealed file of its own (`programs.sealed`, no more than one megabyte, ten seconds after a new one; of one program at most eight
copies in different places) and reads it when it starts,
of it only what the kernel says still runs from the same path. With the saved configuration not encrypted there is no such file.
A program eNGF did not see before its update shows as not signed until it is opened again: its **Allow** by signature does not
apply, so the next rule or the mode decides, while its **Deny** and **Ask** hold. When the file there now has a valid signature of
the same developer or of Apple, the alert says that the program was updated and should be opened again. The kernel's word for the
team is not enough for an Allow: anybody can write a team into a signature of their own and put the real application in its place.
Nor does such a program bring about that sentence: the kernel must also say that a certificate vouched for the running code
(`SignatureProof`). Where it does not say so, the alert keeps its warning about the signature.

**A spoiled signature**: a program can make its own signature fail, by a pipe among its files or a changed Info.plist. A **Deny** or
**Ask** by signature or by developer then goes by the identifier and the team the kernel keeps for the running code
(`CodeSigning.claimed`, `Claim` in `rust/src/programs.rs`), also through helpers and Started by. A team must be the rule's; a rule
without a team needs the kernel's mark for Apple's own code; an identifier alone, all that macOS 27 lets an ad hoc signature
carry, never counts. Nothing opens by
this: no Allow, managed and priority ones included, no exception and no suggestion. But what an Allow or a Continue rule asks of the
connection holds, as for a regular expression that ran out of time (below): **Only through VPN**, its exit countries and a route with
**Block**, which gives no admission as going through a VPN. So a program does not get rid of them by spoiling its signature
(`App::believing_claims`). The connection
is decided with these names and without them, and the stricter result counts (Deny, then an Ask only your own Allow answers, then Ask, then Allow), so posing as a program
that is asked about does not help; **Rule Conditions Now** and `engfctl explain` say so of an Ask that gave way. Such a program is shown as not signed, its alert warns that the signature does not validate, and
the rules listed for it are those that hold it. Limits:
- A program that gives up its own validity gets no names from the kernel. eNGF then uses those it knows for the same code hash from
  before; for code it never saw valid since the filter started there are none, and only rules by path or for every program hold.
  Programs for Apple silicon that the kernel ends when they become invalid cannot do this.
- A program whose file is deleted can lose its path, so a Deny by path may not hold.
- A program signed again by somebody else is another program.
- A **Continue** rule by signature does nothing but hold to its conditions, so such a program escapes what it does: the notification, the capture, and being
  added to a group with the limits and rules of that group. The speed limit of the application itself (section 10) holds.

App by path: a rule made for a program identified by its path (tools without a Developer ID, such as Homebrew builds) is pinned to
that program's code directory hash (`AppRef.pinnedHash`), taken from the kernel for the process that connected. A different
program at the same path (replaced, rebuilt or updated) does not match; the connection then falls to the next rule or the mode, and
the verdict says the program changed. Allowing it from an alert moves the rule to the new build; Tidy Up lists such rules with
**Update Rule**. A rule with **Allow updates at this path** has no pin and matches whatever is at the path, which is how rules made
before pinning behave. Application group members are never pinned.

Two exceptions keep updates from breaking rules. Apple's own programs in the folders of the sealed system volume (`/System`,
`/usr`, `/bin`, `/sbin`) are not pinned, and an older pin does not apply to them: only a macOS update can change them, and
Apple's signature is still required. The same holds in `/Library/Apple` and in the signed images macOS updates with Safari
(`/System/Volumes/Preboot/Cryptexes/App` and `OS`): their files are under System Integrity Protection. Otherwise
`/System/Volumes` and the folders macOS links into the writable data volume (listed in `/usr/share/firmlinks`, such as
`/usr/local` and `/System/Library/Caches`) do not count. For other programs, the app compares
each new build that connects with the rules pinned to its path, again after every change of the rules. The rules move to the
new build by themselves only when it is the same program (signing identifier) signed with a Developer ID by the same team, and
the file on disk is the code that runs; a notification says so. Anything else (another program or team, ad hoc, unsigned,
Apple's signature outside the sealed volume) leaves the rules as they are, sends one notification, and adds to a denied
connection's reason that its rules were made for an earlier version, for as long as they are.

**Tools inside an application**: a program in `Contents/Resources` or `Contents/Developer`, and anywhere in the bundle one with
the name of a tool that serves whoever starts it (a shell or interpreter, `java`, `git`, `curl`, `ssh`, `ffmpeg` and the like), is a
program of its own, not a part of the application, unless it is its main program. The application's **Allow** does not cover it,
since any program could start it to reach the same servers; its **Deny** and **Ask** do, also for what such a tool starts. What the
Allow asks of a connection still binds the tool: **Only through VPN**, the exit country and the route (unless a rule about the
tool itself gives it one). **Allowed without VPN** on the application's rule does not exempt the tool.

**Helpers** (`Rule.coversHelpers`, **Include helpers and programs it starts**): the rule also applies to the tools inside
the application's bundle and to the programs macOS holds it responsible for. **Deny** and **Ask** reach all of them.
**Allow** reaches only those with a valid signature of the same developer team (for Apple's software, which names no team,
only Apple tools inside its bundle). With **Settings > Protection > Rules that include helpers allow: Everything it
starts**, Allow also reaches any program the application itself started; lying inside a bundle proves nothing, so there
the signature is still needed. A rule for the program itself wins over one it inherits at the same specificity, except
for a shared system helper signed by Apple (WebKit's networking, web content and GPU processes, `nsurlsessiond`, `cloudd`,
the CFNetwork auth broker): there an inherited **Deny** or **Ask** of the responsible application is not demoted, so at the
same specificity it beats the helper's own **Allow**. The helper serves every program, so its Allow must not open what
one application's rule closes. An inherited Allow still comes after the helper's own rules.

**VPN kill switch.** Checked before any rule decides, for connections that leave through anything but a VPN tunnel
(not concerned: the Mac itself, the subnet of a physical interface, link-local, multicast and broadcast addresses; a
private address elsewhere, such as a company network behind the VPN, is concerned):

* A matching rule with **Only through VPN** (`vpn: required`) does not apply outside a tunnel, and no other rule may let
  the connection out instead: it is denied, whatever other rules say. The rule is named as the source only when it
  changed the outcome. What decides without it (another rule, a blocklist, the kill switch, the mode) is asked first,
  and when that denies too, it is the source. So a block by a catch-all Deny is logged as the catch-all, not as the
  Allow rule that waits for the VPN.
* With **Settings > Protection > Block connections outside a VPN**, every connection is denied unless an **Allow** rule
  marked **Allowed without VPN** (`vpn: exempt`) matches it, such as one for the VPN program itself. A matched exempt
  rule only lifts the switch; the usual precedence still decides.

The filter applies both with the app closed. Pause and turning the filter off lift them. A tunnel is any `utun`, `ipsec`,
`ppp`, `tun` or `tap` interface, so another tunnel (iCloud Private Relay, a mesh network) counts as well. A connection that
a kill switch rule routes through a VPN service counts as going through that tunnel (section 9, "Through a VPN").

**Exit country.** A rule with **Only when leaving through chosen countries** (`exitCountry`: country codes and what to do when
the country is not known, `block` by default) is a second kill switch in the same place, checked right after the VPN
one and before any rule decides, so no other Allow opens a way around it. Among the matching rules, the first whose
condition fails denies the connection, with that rule as the source only when it changed the outcome (as for Only
through VPN, what decides without it is asked first and named when it denies too); when all pass, the usual precedence decides, so
the condition never changes which rule is the most specific. The exit country comes from the configuration
(`exitCountries`, by interface name, `""` for the default route; the reading for the connection's interface wins, an empty
value means looked up and not known). The app reads it, the filter never looks it up. The filter
ignores a reading that is not from the app or was read before its own network last changed, so then the country is
not known and each rule's choice applies. The same connections are exempt as for the VPN switch (the Mac itself, the
local subnet, link-local, multicast, broadcast), and only outgoing connections are concerned. Pause and turning the
filter off lift it. Rules for Deny never carry the condition.

**Call or game mode.** While **Settings > Protection > Call or game mode** is on (`callMode` in the configuration), a new
outgoing connection of an application chosen for it (`callModeApps`, such as backup, sync or P2P programs) is denied with
`Verdict.Source.callMode`, whatever the rules say. It is checked after the pause and before the VPN kill switch and every
rule; the Mac itself (loopback) is left alone, and incoming connections are not concerned. An application is chosen as in a
Deny rule, so the tools inside its bundle count too. Connections already open go on: only new ones are stopped, which is
what frees the link for a call within seconds without cutting a transfer in the middle of a write. Monitoring mode only
reports what it would have done. It needs no proxy.

**Daily data limit** (`Verdict.Source.dataLimit`, section 10). After the pause and call or game mode, and before the VPN
kill switch and every rule, a new outgoing connection of an application that used up its daily data is denied, even where
an Allow rule names it. Pause and the filter being off lift it; monitoring mode only reports it.

Name lookups are connections too. With a DNS server outside the local subnet, the switch for the whole Mac also stops
`mDNSResponder`, so no name resolves until the tunnel is up, and a VPN set up by host name cannot connect. An Allow rule
marked **Allowed without VPN** for `/usr/sbin/mDNSResponder`, to that server on port 53, lets it.

A universal file has one hash per architecture. A rule made from a file is pinned to the one that runs on this Mac (plain `arm64e`
rather than `arm64e.x1`), and Tidy Up reports a change only when the pin is none of the file's hashes.

Host names: the name a process connects by, and answers it gets from its own DNS server, are claims. Only the system resolver's
answers are evidence (`HostAttribution`). When evidence contradicts a claim (the name resolved, but not to this address) or names the
address differently, the connection is judged both ways and the stricter verdict wins: deny, then an ask with **Block unless I allow**, then any
other ask, then allow. Of equal ones the claim decides. The filter and the routing proxy choose the name the same way. A name
read from TLS counts only when it brings a Deny, so the order of the two names does not speak of it. A claim nothing
contradicts is used as is, so host rules keep working with encrypted system DNS.

A name lookup (outgoing UDP to port 53) carries the name asked for, which macOS fills in for the system resolver. While the DNS
proxy of DNS Protection is running and answers that name itself (blocked or overridden), the lookup is judged without the name
(`DNSLookupFlow`): rules and blocklists for the program, the address and the port still apply, and the proxy refuses the name at
once instead of the lookup being dropped and the program waiting for the resolver to give up. The connection that follows is judged
by its name as before. While the proxy is not running, or forwards the name, the lookup is judged by the name, so the lookup of a
blocked name never reaches the network's DNS server.

Domain matching: `slack.com` matches `slack.com` and `a.b.slack.com`, never `notslack.com`. Names are lowercased, dots at the end ignored.
CIDR works for IPv4 and IPv6 (IPv4-mapped IPv6 is normalised to IPv4; v4 never matches a v6 range).
A NAT64 address (`64:ff9b::/96`, how a network with only IPv6 reaches an IPv4 server) matches the rules, host groups and
blocklist entries for the public IPv4 server in it as well as those for the address itself, and a condition on the
country asks about that server. It never counts as local: one that holds a private, shared (100.64.0.0/10), loopback,
link-local or multicast IPv4 address, or one from 0.0.0.0/8 or 240.0.0.0/4, is only itself. A range inside
`64:ff9b::/96` ranks as the IPv4 range it stands for, so `64:ff9b::/96` is as broad as `0.0.0.0/0`.
A network with a NAT64 prefix of its own cannot be recognized, so address and country rules may miss IPv4 servers there. Hostname-only requests cannot match address rules.

A **regular expression** server (`ServerMatcher.regex`, `HostRegex`) must match the whole host name, ignoring case; a connection
without a name never matches. The pattern is ICU syntax, at most 256 characters, compiled once per engine; one that does not compile
matches nothing and the rule editor and import refuse it. A match is stopped after 5 ms so a pattern
cannot stall the filter. Nobody knows then whether the rule is about the connection, and that never lets more through than either
answer would (`matching::Reach` and `Rules::routing_rules`, tested in `rules/tests_late.rs` and `rules/routing/tests_late.rs`): a Deny counts as matching; an Ask takes the place of an Allow or of the
mode, never of a denial, also top to bottom; an Allow opens nothing, but what it asks of the connection holds (Only through VPN, its
exit countries, a route with Block, which also gives no admission as going through a VPN). All expressions together have 25 ms for one decision, the aliases of the host included
(`ExpressionBudget`); the ones not run by then count as stopped, and the log of the filter says so. The filter refuses a configuration with a pattern that does not compile. It is not available inside host groups, and it ranks below every range and above Any server.

A **network scope** names addresses by their kind, on whatever network the Mac is: **Local Network** (loopback, link-local,
RFC 1918, unique-local, multicast and broadcast, and any range listed in Settings, Protection, Local Network: `AppSettings.localRanges`,
`RuleEngine.Configuration.localRanges`, an address or a CIDR block each, an entry that does not parse is ignored, and so is one that covers too much (IPv4 shorter than /8, IPv6 shorter than /16), both in the Settings field and in the engine; they also count
as local for the incoming allowance and the lockdown exception, not for This Network), **Multicast** (224.0.0.0/4, ff00::/8),
**Broadcast** (255.255.255.255 and the broadcast address of an IPv4 subnet of one of this Mac's interfaces, prefix shorter than /31:
`ConnectionRequest.onSubnetBroadcast`, decided from the connection, and never This Network), **Bonjour** (224.0.0.251, ff02::fb) and **This Network** (on-link: an address inside
a subnet of a Wi-Fi or Ethernet interface of this Mac, or a link-local address that arrived on one; never multicast, broadcast, loopback,
and nothing behind a router, VPN, bridge, AWDL or similar interface, so a private address from another site does not match). It needs
an address, like CIDR. This Network is decided from the connection, not from the address alone. A build before it existed keeps such a
rule as an unsupported server that matches nothing.

## 1a. Schedules
A rule, a separator of All Rules and an application group may each name a schedule (days and times, Objects > Schedules).

A rule's own schedule works in one of two ways. With an action **during the schedule** (`Rule.scheduledAction`, the default
when a schedule is chosen) the rule always applies: while the schedule is open it has that action, in every respect including
ties, and otherwise its own action. Without one the rule applies only while the schedule is open. The separator's and the group's schedules only limit when a rule applies.

A rule applies only while **every** limiting schedule is open: its own, its separator's, and, for a rule about an application group,
the group's. A blocklist in a separator with a schedule blocks only while that is open.

**A schedule that no longer exists**, or cannot be read, loosens nothing. When it was open cannot be told, so it limits no rule that blocks
and no blocklist: these apply all the time. Any other rule never applies with it, one that asks neither: it could take the place of a
wider rule, or of a mode, that denies. With an action during the schedule the rule keeps its own action, unless one of the two is
Deny, which then holds, or its own is Allow, whose place the other one takes. An Allow through a VPN, or one
that may not leave without its route, stays: the other action would let the connection out past that. This goes for the rule's own schedule, its separator's
and its application group's. A **group that no longer exists** matches nothing, whatever the rule does, since nobody can say whom it
meant. The app refuses to delete a schedule or a group that is in use, and the filter does not take a configuration in which one is
missing: it keeps the rules it has (section 6, "When the filter cannot use rules"). Only a separator's schedule may be missing there.

A schedule only decides whether a rule applies: it does not change which of the applicable rules wins. The engine reads the clock
it is given, so the filter keeps the hours with the app closed, in the Mac's current time zone. When a schedule opens or closes
and a connection already open goes from allowed to denied, the filter ends it (it looks every 5 seconds). One that would now be
asked about stays open.

Rules with a schedule, of either kind, are left out of Tidy Up's redundant and never reached findings, both as the rule found and as the rule
covering another. DNS sinkholing leaves scheduled blocks to the filter.

## 2. Which applicable rule wins (first difference decides)
**Managed rules come before every step below.** A rule of the managed settings (a configuration profile, `docs/MANAGED.md`)
beats every rule that is not one, priority rules included, and every blocklist entry. Read top to bottom too it comes first, whatever the order, since the
order is the user's. Between managed rules the steps below apply; they all have the same creation time, so their ids
settle the last tie. Managed rules are in a group of their own that is in no profile and always on, so they apply whichever
profile is active, and they cannot be turned off, edited or expire. Only the filter makes them, from the managed
preferences it reads itself (`ManagedSettings.applying`): a rule the app sends is never managed, and whatever the app sends
in the managed group is dropped. While the managed settings set a mode or hold a rule, the filter also ignores the
switch that turns filtering off, a pause and monitor only, and the managed mode replaces the profile's.
The user can still only tighten: a managed Allow decides among rules, but what blocks outside the rules still blocks the
connection it covers: call or game mode, a reached data limit, the VPN kill switch, a VPN or exit country condition of
another rule that fails (section 9), Lockdown, inspection (sections 12 to 15), Tripwire and the question asked again for
a program whose signature changed. A managed Deny also blocks eNGF's own connections it covers, such as the update feed
and the OpenHash lookup.

0. **Priority.** A priority rule (`Rule.isPriority`) beats every rule that is not one, and every blocklist entry. Between priority
   rules the steps below apply. Alerts never create priority rules; **Allow** in What Was Blocked makes one only when an ordinary
   rule would still lose.
1. **Specificity**, more specific beats broader. Compared lexicographically in this order:
   server (host or single IP > domain, more labels first > CIDR, longer prefix first > regular expression > any; a network scope ranks among ranges, Local Network below every written range, then This Network, Multicast, Broadcast, Bonjour),
   then port (single > range > any), then application (specific app > app group, tag, developer or Apple services > any app),
   then the number of non-wildcard protocol / direction / interface conditions.
2. **User rule beats blocklist** at equal specificity (see below).
3. **Deny beats ask beats allow**, and an ask rule marked **Block unless I allow** beats one that is not: with nobody to answer, the first
   blocks and the second lets through.
4. Newest `createdAt`, then rule id (total order).

A rule may name a **host group**: addresses, subnets (CIDR), ranges (`first-last`), host names (that name only) and `*.domain` entries. It applies
when any entry matches and ranks as the same rule written for the narrowest entry that did. A missing group matches nothing.

An **own application** is a host group of the kind Own Application: servers (names, `*.domain` entries or addresses) plus optional **ports**
written like a port group's entries, each optionally for one protocol. A rule that names it matches a connection when a server entry matches
**and** the connection's service port and protocol are among its ports (no ports: any port). The rule's own port and protocol conditions
still apply on top. It ranks as the same rule written for the narrowest server entry that matched; the ports do not change the rank. Ports
that cannot be read leave the object matching nothing, and the filter refuses a configuration that carries them. The protocol the filter
identifies from a connection's first bytes (section 12) is known only after the connection is decided, so it is not a condition.
Byte patterns of the object can only end a connection a Deny rule names (section 13).

A rule may name a **tag** (`AppMatcher.tag`): a label an application group carries (`AppGroup.tags`, compared lower case with white space
collapsed). The rule applies to a program that is a member of at least one group with that tag, matched member by member exactly as for an
application group (`AppRef.matches`, and the tools of the application for a rule that blocks or asks). It sits where an application
group condition sits: same rank in step 1, the same helper option, and the same schedule rule, except that each group counts through its
own schedule: a program counts for the tag through a group only while that group's schedule is open (section 1a). The result does not
depend on the order of groups or tags, and two groups carrying the tag simply add their members. A tag no group carries matches nothing.
Two rules, one for a group and one for a tag that group carries, are two rules of equal specificity: the usual tie-breaks decide.

A rule may name a **port group**: ports (`443`), ranges (`8000-8100`) and service names from the catalog (`https`, every port of that name),
each optionally for one protocol (`tcp:443`, `443/udp`). The engine reads the rule as one rule per entry, all with the rule's id, so each entry
ranks as a single port or a port range would. An entry for another protocol than the rule's own is left out, and a missing group matches nothing.

## 2a. Top to bottom (optional)
With **Rule Evaluation: Top to Bottom** the configuration carries an order of rule and blocklist ids
(`Configuration.order`) and section 2 does not apply: of the applicable rules and blocklists, the highest in the order
decides. Priority has no effect. Section 1, the blocklist matching of section 3, lockdown, pause and what happens when
nothing matches are unchanged. An id missing from the order comes after all listed ones; between two
such, section 2 decides, priority included.

Switching it on starts from `RuleEngine.precedenceOrder`, which reads top to bottom as precedence decides, except that
each blocklist takes one place. The rows of one separator are kept together. A new rule goes above the first rule or
blocklist that would otherwise match everything it matches; automatic blocks (Scanners, and the rules of Blocked Trackers
made by the Trackers report) and priority rules go to the top, so a tracker block decides before an app's broader Allow
such as `Zen → any server, 443 TCP`.

A block of one server for every program that eNGF makes itself (a detection set to block, `engfctl block`) goes to the top
too and carries a mark saying so (`Rule.isAutomaticBlock`), which it keeps when approved. No automatic section holds it, nor
the section or Keep at Bottom of its group: there an app's Allow above it, or a section switched off, would let the
connection through. Only the user moves it or puts it into a section. One that an earlier version left in **Unapproved**
goes first when the same block is asked for again; a Deny the user made or approved stays where it is. Rules made from an
alert and rules imported from another firewall are not marked: they stay in Unapproved, wherever that section stands. An
eNGF export or a synced Mac keeps the mark.

A Deny added with `engfctl rules add` for one program, one server and one port, as `explain` suggests it, goes above the
Allow that lets that connection through, into the same section. This needs a connection of the program since eNGF started.
An Allow of that kind goes above the blocklist that blocks the connection now, into the section of the list, so it applies while the list
does. It stays where new rules go when a section holds it, as Temporary holds one that ends, or when a rule between the list and that
place may stop a connection it allows (a Deny, an Ask, an Allow only through a VPN); `rules add` then says that the list still
blocks it. A rule that is switched off does not hold it there: switched on later, it stays below the exception. One that only its section,
rule group or profile keeps from applying now does. Any other rule added
so, and a Deny and an Allow for the same program added together, is placed as pasted rules are.

A separator or rule group with **Keep at Bottom** stays after everything that is not kept there, whatever is added,
approved or moved; a group only with its rules that are in no separator.

A rules export carries the order (blocklists by id, else by name) and the separators, and is then written as format
version 2 so that a reader which would ignore them refuses it. Replacing takes the file's evaluation and separators;
merging keeps the current evaluation, and top to bottom keeps the file's sequence among the imported rules.

### Rules with a list of their own
A rule may keep its servers in a host group that has the rule's identifier (`RuleFolding`). Merge in Tidy Up makes such a rule of
rules that differ only in their server, and a lasting answer to an alert adds its server to one. Both need the same program, port,
protocol, direction, other conditions, action, rule group, section, review state and notes, no name, and nothing else set (priority, schedule,
VPN, route, extras). By specificity a list ranks as the entry that matched, so nothing changes. Read top to bottom a rule moves up to the
one that takes it in only when no blocklist, and no rule that decides otherwise and may match the same connection, stands in
between. An answer joins a list only above the rule that decides the connection now, with no blocklist below, and when it hides no rule below other than one
about everything it matches. Rules and blocklists that are switched off count as well,
so they still decide when they are switched on; so does an order kept from an earlier use of top to bottom. When top to bottom starts without
such an order, a Deny with a list stands by its narrowest entry and an Allow by its broadest, so the order can only be stricter. The list goes
with its rule. A host group the user made is never added to.
A rule with a list that gets a place, or servers from another Mac, goes above an Allow that would decide one of them; one in a
separator stays in it, also below an Allow above that separator.
A rule that gets its first list gets a new identifier, so another Mac never takes it for the rule about one server it still has.
Sync: a merged rule is not a deletion. The other Mac keeps its rules and gets the one with the list beside them; read top to bottom, a Deny or
Ask that comes stands above a list of allowed ones with its server. The list of a Deny gets the servers the other Mac added, unless a rule here
of its own decides otherwise about one; the list of an Allow only when the user accepts changed groups. Sync never takes a server off a list, never
deletes a Deny with a list, narrows one only when the other Mac's list holds all its servers, and never makes an Allow of it. A list denied
there and allowed here is offered as denied, whichever is newer. So a server allowed again, or an Allow deleted, for one server elsewhere is
changed on each Mac. Undo of a merge gives back the rules, but the matches they had stay with the rule that took them in.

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
Outgoing connections are matched by name and address. An address entry (IP, CIDR, or a URL on an address) does not match an outgoing connection that has a host name when its address is a shared CDN one (`SharedInfrastructure.sharedRanges`: GitHub Pages, Fastly, Cloudflare, Akamai, CloudFront, a Google Cloud load balancer range): it would block every site behind that address. Name entries still match there, and a connection without a name is matched by its address as before. Incoming connections are matched by address only (IP and CIDR entries,
and URL entries that name an address): the caller's name is whatever its own DNS says.

**Names behind an alias** (`Configuration.blocklistsFollowAliases`, Settings, Protection, Blocklists follow DNS aliases, off by
default). A name in DNS can be an alias (CNAME) of another: `metrics.shop.example` of `x.tracker.example`. With the option on, an
outgoing connection is also looked up in the blocklists by each name its own name is an alias of (`ConnectionRequest.aliases`):
* only name entries of blocklists look at an alias. No rule ever matches one, whether it allows, asks or denies;
* by precedence, every rule for a host or a domain that matches the connection's own name wins, for any program and port, also as an
  entry of a host group or an own application, and whatever the entry of the list is: `Allow any app → metrics.shop.example` and
  `Allow *.shop.example` both win against the host entry `x.tracker.example`. So does a rule for a single IP address. A rule for
  any server, a range or a regular expression loses, as it does to an entry for the name itself: `Allow Safari → any server` does not
  lift the block. (The entry ranks between a range and a domain of one label.) An entry for the connection's own name comes before one
  for an alias, and an earlier alias before a later one. Top to bottom, the list decides at its place in the order;
* outgoing traffic to port 53, whatever the program and protocol, and any connection of the system resolver are never judged by
  aliases. Blocked, a lookup could not bring the answer that corrects a changed or forged alias, and no exception for one program could
  reach it. The connection that follows is judged;
* an Allow rule that would let this program reach the alias itself, over the list, is an exception for it too: that alias is set
  aside. It does not allow the connection, which is then decided by its own name and any other alias;
* Tidy Up does not call an Allow or Ask rule redundant while it is what beats an entry for an alias;
* scope, schedule, report only, pause, Lockdown and Monitoring Only apply as to every blocklist entry.

The reason names both: `Blocked by blocklist “Trackers” (matches *.tracker.example) because metrics.shop.example is an alias of
x.tracker.example`. Nothing else records the alias: the app, which sees no DNS answers, reads it back from there when it asks the rules
about a recorded connection again (`ConnectionRequest(_: Connection)`).

The filter takes aliases from the plain DNS answers it names addresses by, under the same terms: the answer to a query it saw on the
same flow, from the system resolver for every program, from a program's own resolver for that program alone. Only the chain that starts
at the asked name counts, eight steps at most. A newer answer replaces an older one, one is forgotten after two hours, and all are when
the option is turned off. The answers of programs' own resolvers have a limit of their own, so they cannot push out the system's.
With DNS Protection on, macOS names the program that needs the name as the one asking, not the system resolver. An answer then counts
for every program when it came from the server set in DNS Protection, for everything or for that domain, or from one of the network's own
DNS servers. From any other server it counts for the program that asked alone, or for every program when macOS does name the system
resolver as asking. From the program's own resolver in DNS Protection it counts for that program alone, and for none when macOS names the
system resolver. A lookup one process makes for another, as a browser's network process does, can count for the wrong one of the two. So an alias
is not known for a connection that starts before its answer was seen (the name was looked up before the option or the filter was turned
on), with encrypted DNS that does not pass through eNGF's DNS Protection, inside a browser that uses its own DNS over HTTPS, and
without the filter (monitoring only).

*A limit of macOS.* While DNS Protection is on, macOS keeps every incoming UDP packet sent from port 53 that is not the answer to a
lookup from the program it is for, also on loopback. Neither the filter nor the DNS proxy is shown it, so no rule can let it
through and nothing is logged (checked on macOS 27, 2027-01-02). Ordinary lookups are not affected. A DNS server on this Mac that
others notify from port 53 needs DNS Protection off.

**Report only** (`BlocklistStatus.reportOnly`: `isEnabled` false, `reportsOnly` true). A list in this state blocks
nothing and does not change precedence. A connection the configuration allows is evaluated a second time with every
report-only list turned on (`View::Reported` in `rust/src/rules/lists.rs`); when one of them then decides it with a deny, the connection is
still allowed and is recorded with that list as its source, `Verdict.wouldHave` deny, and a reason that starts with
`Report only:`. So a user rule of equal specificity still beats the list, as it would when the list is on. A connection
denied or asked about anyway is not reported. Pause, the filter being off, and a list switched off by its separator or
made for another Mac report nothing. A configuration that does not know the field reads such a list as off.

The built-in Known Trackers list (`TrackerCatalog.listID`) and subscribed lists are ordinary blocklists here. The
Trackers report's per-app switch adds ordinary deny rules (`App → any server in tracker domain`, outgoing) to the
"Blocked Trackers" group (`AppModel.blockedTrackersGroupID`). Being app-specific, they beat the same entry on a
blocklist and an any-app exception for the same domain. A host exception (what "Allow Exception" creates) is more
specific than the domain, so it still lets that one host through, and a priority rule beats them.

The Services screen adds deny rules (any app → a service's domain or host, and the service's installed app → any
server, outgoing) to the "Blocked Services" group (`ServiceCatalog.groupID`), with stable identifiers. App Telemetry on servers
other programs use too (Docker Desktop, Claude) names the developer instead of any app. They are ordinary
rules: because the server is compared first, they beat an app's `→ any server` allow, while an allow rule naming one of
the service's hosts for one app still wins. The screen counts such rules. Read top to bottom (section 2a) a new block stands at
the top, so an allow rule wins only when it is moved above it, and of the rules
naming one of its servers only those are counted. A broader allow above the block (any server) wins too, but is not counted.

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

## Protected built-in rules
The rules of the three built-in groups (Apple Services, Apple iCloud, Local Network Discovery), known by their fixed ids
(`BuiltInRules`), can be switched off and on, duplicated and exported, but not edited, moved to another group or deleted one by one:
`AppModel` refuses it, so the editor, a multiple edit, Tidy Up and `engfctl` all meet the same rule. A rule of the user's in one
of these groups is an ordinary rule. Deleting a whole group stays possible and is remembered (the offer does not come back).
Importing in merge mode keeps the rules already there; importing in replace mode replaces them like everything else.
**Restore Built-in Rules** (Rules, the rule's inspector or menu) puts every changed or deleted built-in rule back as shipped,
in the groups that exist, and keeps whether it is on, its notes and its usage. Tidy Up has no finding for a built-in rule.

## Simulator processes
A process that runs from the Simulator's folders, `/Library/Developer/CoreSimulator/` or the same under a user's `~/Library` (`AppIdentity.isSimulator`, by path alone; a folder of that name anywhere else does not count) is a Simulator process, not a macOS one,
even when its bundle identifier and Apple signature are a Mac app's (Maps, Safari, system daemons). Its `AppIdentity.id` is the bundle
identifier behind `simulator:`, so it is a row of its own in Applications and the Network Monitor. A rule that identifies an application by
code signature matches only processes of its own world when it is an Allow rule: a reference with a CoreSimulator path (`AppRef.isSimulator`) matches Simulator
processes, any other reference matches macOS ones. Deny and Ask rules by signature hold back both worlds (a program copied into a look-alike folder cannot slip past them), and so do the tools they hold back. A rule that names a
path, or any application, is unchanged. Rules saved before this, without a path, are read as being about the Mac.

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

A process keeps the script it was first seen with, as the interpreter has loaded it. If the file, or the link to it, changed
after the process started and before its first connection, no Allow for the script applies. A copy of the process (`fork`) has the
script and the start of the one it came from: with Process Tree as the Endpoint Security extension tells them, without it as
long as the older process runs.

This narrows what a rule for an interpreter covers; it is not a barrier against hostile code. The arguments are read
from the process, which can rewrite them, and the environment can make an unchanged script load other code. A script given
without its whole path is looked for in the folder the process started in, which the Endpoint Security extension tells while it
follows programs (Process Tree); no Allow applies to a process whose start it did not tell. macOS tells it up to a third of a
second late, so the filter waits for it at the first connection of a script given without its whole path: at most 0.6 s for each
process and 4 s in 10 s for all, since other new connections wait meanwhile. Past that, no Allow for such a script applies until the news is there. Nor does one when so many programs run at once
(4,096) that the filter had to forget how this one began. Without the extension, and for a
process older than its link, it is the folder the process is in at its first connection, which the script can have changed.

## 5. Pause
While protection is paused (`FilterPause` in the configuration), every connection is allowed with `Verdict.Source.paused` and still
logged. The filter switch comes first; the pause comes before rules and blocklists. A timed pause ends at its time in the extension
even when the app is not running; a pause until restart ends when `kern.boottime` changes. Within 5 seconds of that time the filter
also ends the open connections it let through that may not stay open: those the rule of a local model denies, those a kill switch
routes, and those denied by a rule with a time limit, or by a rule or list with a schedule (section 1a, its own or that of its separator or
group), since "deny from 20:00" is only put off by a pause from 19:58 to 20:03. Whether a Deny covers the program is asked as for a new
connection: also by the identity a damaged signature still claims, as a helper and as a tool inside an application. A pause ended by hand does the same. A Deny
without either, and Silent Deny, stop only new connections, unless a schedule that closes with the end of the pause leaves the connection to them.
An Allow whose schedule closed in the middle of a pause leaves open what was opened during the pause, since the filter does not know when the pause began.
The time is that of the Mac's clock, so a clock set forward ends a pause, and one
set back makes it longer.

## 6. No match
Outgoing: the operating mode decides (Alert = ask, Silent Allow = allow, Silent Deny = deny).
Incoming: allowed when it comes from the local network and the active profile trusts it (`Profile.trustsLocalNetwork`, set in
the profile; when not set, the setting "Allow incoming connections from the local network" decides)
(`Verdict.Source.localNetworkIncoming`), else the active profile's incoming default (allow if there is no profile).
Filter switched off: everything is allowed, `Verdict.Source.filterDisabled`.
A connection for which macOS names no address waits for its first data. When there is still none, it is judged as one to an unknown
address (`Endpoint.unknownAddress`): no rule for an address or a country covers it, every other rule, Lockdown, the VPN kill switch and
the mode do. When it has no name either and only Alert mode would ask, it is blocked at once and logged: there is nothing to answer, and
the program can try another way.

The built-in **Local Network Discovery** group holds six rules for incoming traffic from the local network only. Four Allow rules, each for one Apple program with a
verified signature: `mDNSResponder` on UDP port 5353, `rapportd` (Continuity) on TCP, any port it picks, and `AirPlay Receiver`
on TCP ports 7000 and 5000. Two Deny rules for `netbiosd` on UDP ports 137 and 138 (NetBIOS), by path. They are the narrowest rules for that traffic, so they beat a catch-all Ask or Deny rule
(for example "BLOCK ALL") by the usual precedence. In top to bottom order it is placed above a catch-all rule like any new rule. It is created on a new install only, on in the profile, and
stays deleted when the user deletes it; an existing setup keeps what it has, because a rule that names an address range
outranks an older deny or ask rule for that traffic. Other discovery traffic (WinBox) and other accepted TCP
connections need rules of their own. Lockdown denies incoming
connections that no rule allows, except those from the local network while the profile or the setting trusts it: they stay
allowed, as outgoing ones to the local network do. So with that trust on, another device in the same network still reaches
this Mac in Lockdown; turn the trust off, or make a Deny rule for incoming connections, to stop that. These rules apply in Lockdown too.

An **Ask** verdict is held for an alert, and allowed when no app is connected to ask. A rule with **Block unless I allow**
(`Rule.blocksUnlessAllowed`) is denied then instead, and also when its alert times out (whatever the setting for
unanswered alerts says), alerts are switched off or too many are waiting. Only the user's own Allow lets it through.

With **Block unknown connections while eNGF is closed** (Settings, Protection, `Configuration.deniesWithoutApp`, off by
default) every Ask verdict is denied while no app is connected, new connections as well as held ones once the app has been
gone for 10 s (`RuleEngine.withoutApp`). The reason in the log is "eNGF was closed: connections it would ask about are
blocked". Allowed all the same: the system DHCP client, connections to loopback, and outgoing connections of the
system resolver (`/usr/sbin/mDNSResponder`, signed by Apple) and of eNGF itself (by its team). Rules, blocklists, the
silent modes for connections no rule covers, Lockdown, a pause and monitoring only decide as before, and so does a question about a program that a rule
or the mode lets through (changed code, secrets read, a new server): without an app it is not asked. The option is part of
the saved configuration, so it holds after a crash, a restart and an update, unless that configuration cannot be read.
A restored or synced file without keys never turns it on: a Mac nobody sits at could lose its network. A DNS resolver of
your own (unbound, dnscrypt-proxy), a VPN and the page of a network login are unknown connections like any other and need
Allow rules. If eNGF cannot start, turn the filter off in System Settings under Network, Filters. While an update replaces the extension and
the app is away, unknown connections are denied for that time. A filter that does not know the option allows, and a
configuration of an older app without it counts as off.

**A setting that cannot be read** takes a default, or the strict value where there is one, and the others stay as they are. If the
filter could let more through with that default, nothing is sent and it keeps its rules until the setting is set again or the person
takes the default (strip above the main window). The same for the Endpoint Security extension. A filter that has no rules of its own
is sent these all the same, and so is one that lets everything through when the filter, a paused protection or blocking is switched on again,
or Lockdown is. Settings of DNS protection leave it as it is in the same way.

**When the filter cannot use rules.** Four cases, and eNGF names each one. As long as the filter runs other rules than the
app shows, a strip above the main window says so, whatever the notification settings are.

1. *A rule it cannot use* (`ConfigurationValidator`: a regular expression that does not compile, a group, port group or
   schedule that is gone, too many of something). The app checks before it sends: it marks the rule and sends nothing until
   the rule is corrected or switched off. When that begins it writes an audit entry and posts a notification, once for the same problem, also over restarts of eNGF; the menu bar
   panel, `engfctl status` and the answers of `engfctl` to changes say it as long as it lasts. Only marked
   is a rule under a separator whose schedule is gone, a leftover of older versions: it blocks all the time and does
   nothing else (section 1a); a blocklist there keeps blocking. The filter checks again and refuses such an update as a whole. The rules in force
   stay. With none from before, the filter goes on as it started: the mode for new setups (Alert), and managed rules.
2. *Rules the engine cannot read* (a mistake in eNGF, never a rule of the user). The rules in force stay. If none of the
   user's were in force since the filter started, it takes the previous saved copy at start (with the switches of the refused one where those
   enforce more), and without a usable one only what the
   Mac and eNGF need goes through (`RuleEngine.strict`): loopback, the system DHCP client, and outgoing connections of the
   system resolver, of eNGF, and of Apple's `mdmclient` and `apsd` (device management and push), each at its own path and
   signed as part of macOS. Everything else is denied with the reason "The rules could not be read: only what the Mac needs
   goes through", open connections included. Managed rules still hold and decide first, also ones that arrive later. The
   filter switched off, a pause and monitoring only still let everything through, unless managed settings enforce
   something; Lockdown sets a pause and monitoring only aside, as always.
3. *Saved rules that cannot be read at start*: both saved files are damaged (unreadable, not a configuration, or sealed with
   a key the Keychain answers it no longer has), or gone although one was saved (the switches or the digest beside them show that). Only the essentials go through, as in 2, until the app sends its rules, which it does as soon as
   it opens. An answer that there is no key is told at once, and the Keychain is asked again every second for half a minute, in
   case it came too early after a start (counted from that answer, not from a silence before it). A usable previous copy still comes first, also when only the main file is missing. A first installation, where
   nothing was ever saved, is no failure: managed rules, and what they leave open goes by the mode for new setups (Alert,
   which lets through while no app is there to ask). When every file in the folder was deleted the two cannot be told
   apart, and the filter starts like a first installation. Only root can do that.
4. *The Keychain does not answer* when asked for the key of the saved files. Only the essentials go through from the first attempt. The filter
   asks again every second for half a minute and every ten seconds after that, without an end, until the key is there or the
   app sends its rules. Then open and waiting connections are decided again. A Mac whose Keychain is late feels it as no
   network for those seconds: names resolve, but programs that connect at login fail and have to try again.

In 3 and 4 the configuration cannot say whether anything is to be blocked at all, so the filter keeps its last switches
(filter off, monitoring only, a pause, Lockdown, the mode) in a small file of their own beside it, `configuration.switches.json`
(`SavedSwitches`). Whoever chose that nothing is blocked is not cut off. A Lockdown or Silent Deny
that waits to be kept is there with its deadline and what it replaced (never what a rule says), so it ends in time without the main file
too. The kinds of risky changes in force and waiting are there too, and the ids of such rules (up to 1,000, nothing of what
they say), so that a previous copy from before the user kept one does not put it back, and still puts back another of its kind. Of the previous copy and these switches the stricter counts, for the mode as well, and of two deadlines the later. The file is not encrypted, since it is needed when
the Keychain is silent; it lies in the same folder only root can open, where a plain configuration is accepted too, so it
opens no new way to switch enforcement off. A missing or damaged one counts as everything on. It is written the first time a
version that knows it starts with readable rules or saves some.

While eNGF is closed nobody is told: the filter runs without a user interface and cannot post a notification. It writes the
reason to the system log and hands it to eNGF when that opens. What shows until then is a Mac whose programs get no network.

**Incoming SSH and Screen Sharing are denied in 2, 3 and 4.** A Mac nobody sits at, without a managed rule that allows them,
cannot be reached until rules are read. Ways to repair it: open eNGF, which sends its rules (an eNGF that opens at login does
so by itself); a managed rule that allows the connection (docs/MANAGED.md), also one that arrives then, since `mdmclient` and
`apsd` go through; the filter switch in eNGF; or System Settings, Network, Filters. From afar only the managed rule works, so
make one before you need it.

## 7. Verdict
`Verdict { action, source (.rule / .blocklist / .modeDefault / .incomingDefault / .oneTimeDecision / .filterDisabled / .paused / .lockdown / .vpnKillSwitch / .callMode / .dataLimit / ...), reason }`.
`reason` is human readable, e.g. `Allow Slack → any server in slack.com`.

## 8. Geographic scope (geo)
`RuleCondition.geo` restricts a rule to remote addresses whose country (ISO 3166-1 alpha-2) is in `GeoMatcher.countries`
(or not in `GeoMatcher.except`; `.any` skips the check). A rule with a geo condition is *more specific* than one without
(geo counts among the non-wildcard extras in section 2's specificity order), so `Allow Slack → any server in RU` cannot
leak to non-Russian addresses while `Allow any app → any server` still wins elsewhere.

The filter extension and the app evaluate the condition with the same offline country database (DB-IP Country
Lite or the user's own): the app hands it to the extension over XPC and the extension keeps its own copy, so rules
apply with the app closed. Local network addresses have no country, nor do those
the database lists as unknown (`ZZ`), so neither form of the condition catches them.
Until the extension has received a database, a geo condition matches nothing.

**Unknown countries** (`Configuration.countsUnknownCountries`, Settings, Protection, "Every country except" rules also stop unknown
countries, off by default). With the option on, a Deny or Ask rule for every country except some also matches a public address whose
country is not known. An Allow rule never does, nor does a rule for named countries, and an address of the local network, one that is
not public, or a connection without an address stays outside. Without a database every public address counts as unknown, so such a Deny
rule then blocks them all.

Nothing is sent to a third party to
evaluate a rule.

Countries are picked from a list in the rule editor; the engine does not silently
normalize or drop them. The list leaves out seven places the database files under another country (such as the Canary
Islands, under Spain). A rule that already names one is kept as it is, and that place matches nothing.

## 9. Routing and priority
An **Allow** rule may say how what it matches leaves the Mac (`Rule.routeVia`): through one network interface
(`interface(name:)`, such as en0), whichever interface is on a network bound to a profile (`profileNetwork`, shown as
Known network; see below), a SOCKS5 proxy or an HTTP CONNECT proxy, or to another server instead of the one it asked for
(`endpoint`, shown as Another server; see below), and with which service class
(`Rule.serviceClass`: Background, Best Effort, Video, Voice, Responsive, Signaling; it sets the Wi-Fi access category, and a
DSCP mark only on networks macOS treats as DiffServ domains). The filter extension's transparent proxy relays such
connections; every other connection is declined by it and goes directly, as without eNGF. Routing never changes a verdict,
precedence or what is logged: it applies only to connections that are already let through.

**Which rule routes** (`RoutingTable.route(for:in:)`). The lookup is independent of the rule that
decides the verdict. Among the applicable **Allow** rules (section 1: enabled, in an active group and profile, in force,
conditions matching), the route comes from the strongest one carrying `routeVia`, and the class from the strongest one
carrying `serviceClass`; the two may be different rules. Strongest means: a priority rule first, then the more specific
(section 2), then **the earlier one in the rule list**. Top to bottom (section 2a): the higher one in the order, then the
earlier one in the list. So a broad "Allow node via en1" keeps routing node when alerts later add Allow rules for its
single hosts. A Deny, Ask or Continue rule never routes.

**Judged on the way it leaves** (`RoutingTable.admittedExits`). The filter judges a connection on the interface the system
would use, so the proxy judges it again, by the same rules and by both of its names, on the one the route leads to: an
interface, the interface on a known network, the tunnel of a VPN, or the interface to the route's proxy. What denies it
there makes that way count as not there: above all **Only through VPN**, **Block connections outside a VPN** and the exit
country, whichever rule carries them, the routing one included, but also a Deny rule for that interface or Lockdown. Only
**Allowed without VPN** lets it out, where section 1 lets it. An Ask counts as answered only when it is the very one the
filter asked. When no rule decides and only the mode would, the rule with the route is the answer, unless a VPN condition is
not met. With **Connect directly** the connection then goes where the system sends it, if the rules let it leave there; with
**Block** it is closed. "Any VPN" takes the next connected service whose tunnel is allowed, and the link quality fallback
gives way to the rule's own route. Without a route, after "Connect directly" or for a relay that only keeps a speed limit,
the connection is judged in the same way, and there nothing stands in for the mode: a connection the rules let out only in
the tunnel is closed when the VPN drops, it does not go on beside it. A proxy sends the connection on in a way nobody knows: its exit country counts as unknown,
and one on this Mac (127.0.0.1) is no VPN. Give a rule for such a proxy, Tor for example, **Allowed without VPN**; the
proxy program's own connections are judged by themselves. **Allowed without VPN** answers **Block connections outside a VPN**
only, not another rule's **Only through VPN** or exit country. It names the application, so the relay's own connection, which
the filter sees as eNGF's, passes that switch as well (`RelayPasses`): only one the extension itself opened, only to the
place and by the interface that were judged. A DNS lookup of eNGF to that same address and port passes with it while the relay
is open. Every other rule goes on applying to eNGF's connections.

*When it is checked* (`Relay`, rust/src/relay.rs, by `RelayPath` in relay_path.rs). One check for every connection of a relay: before it is made, on
the interface it really has before any data of the application goes, and before the next data after each change of the
network, the VPN services or the rules. So it holds for each destination of a UDP socket, for a connection made again after a
pause, and for the direct way after a route failed. An open connection that fails it ends. The interface to a proxy or server
given by name is known only once connected: before that the connection is refused when no interface that is up would be
allowed, and otherwise such a proxy has heard the destination's address and port, or its name, before the second check. A change is
known when macOS reports it. The log says "direct, en0 not allowed" or "blocked, en0 not allowed". A rule whose own route
can never be used for that reason is marked in the list (`ConfigurationValidator`); it holds no change back.

**How long a way may take** (`rust/src/relay.rs`). A connection by a route that waits for its interface, proxy or server for 5 s,
or is refused by the proxy or server, counts as failed. One that neither waits nor fails has a limit from its start: 5 s for each
destination of a UDP flow, with a route or without, 30 s for another server over TCP, and 120 s for a proxy over TCP, which
answers only once it reached the destination itself (Tor builds a circuit first). A TCP connection by an interface, or without a
route, has the system's own limit. Once a connection was ready the limit of its start is over. What happens then:

* The route of the flow counts as unavailable and its rule decides: **Connect directly** or **Block**.
* Another server that cannot be used for one further destination of a UDP flow: the rule of that destination decides for its datagrams alone.
* A UDP destination without a route loses the datagrams that waited for it. When it was the limit that ended it, further ones are
  dropped for 30 s, so that it does not hold up the others each time, unless the network or the rules change before. They are never sent another way for that.

**Known network** (`RouteTarget.profileNetwork`). The rule names a
profile; the route is the interface that is on one of that profile's bound networks now (subnet and router hardware
address, as for switching profiles), the first by name if several are. The extension reads each interface's network for
every such connection, and again when the connection is ready, before any data goes; a relay whose interface moves to
another network is ended within about 2 s. No interface on such a network (another Wi-Fi joined, the router's address not
resolved yet, an IPv6-only network, no network bound on this Mac) makes the route unavailable, and the rule's fallback
applies. The router addresses stay on this Mac: the app sends them to the extension with the configuration, never in a rule.

**Another server** (`RouteTarget.endpoint(host:port:)`). The connection goes to the address or host name the rule names,
at the rule's port, or at the port it had when the rule names none. TCP, UDP and QUIC. Only the destination changes: the
application still sees the server it asked for, so with TLS the other server must present that server's certificate. The
log keeps the server the application asked for and adds "via server 10.0.0.2:8443".

*Judged twice* (`RoutingTable.admitsRewrite`). The filter judged the server the application asked for, so the proxy judges
the other one by the same rules and for the same application before it connects. A Deny or Ask rule, a blocklist, Lockdown,
Block connections outside a VPN or any other protection that stops it makes the route unavailable, and so does a kill switch
route the application has for that server (an Ask cannot be shown at this point, so it counts as no). When no rule decides
and only the mode would (Ask or Silent Deny), the connection may go there: the rule that names the server is the answer,
unless a VPN condition for that server is not met. A
host name is judged by its name before connecting and again by the address it turned out to have, before any data of the
application goes; for TCP the connection to that address is then already open, and closed. New rules that no longer allow
the other server end the relay.

*Limits.* Port 53 is refused as the rule's port, since lookups belong to DNS Protection (and port 53 never reaches the
proxy). A multicast, broadcast or unspecified address is refused. This Mac itself (127.0.0.1) is allowed, for a program
that listens here; a connection the application makes to loopback itself is never routed. A UDP socket that sends to
several destinations: a datagram goes to the other server only when the route of its own destination is that same server,
replies carry the destination the application sent to, and every other destination keeps its address. Each destination
sent to another server has a local port of its own, so that replies can be told apart when two go to the same one. If the
other server cannot be used for the destination the socket was routed by, the rule's fallback applies to the whole socket;
for a further destination, only to that one, for a minute or until the rules change (then the other server is tried
again; an exchange that already goes directly stays there until it is idle). When rules change, each destination is judged
again: one whose route no longer names the server stops going there, and its next datagram is decided anew. A destination
the rules deny gets nothing. A number the system reads as an address ("10.1", "0x0a000002") is refused as a server name.

**Through a VPN** (`RouteTarget.vpn`, shown as "Any VPN" or the service's name; behind the defaults flag
`ENGFRouteViaVPN` until the live checks pass, and without it the target is never usable, as one this version does not
know). The rule names a VPN service of the network settings by its ID, or any VPN. The proxy reads the services and their
tunnels on each network change and every 2 seconds, never per connection; the route is the tunnel (`utunN`) the service is
connected through now, for "Any VPN" the first connected service by name. The relay checks again when its connection is
ready that the service is still on that tunnel and that the connection bound it, and a relay ends within about 2 s when the
service disconnects or reconnects on another tunnel. A disconnected service, a service this Mac does not have (rules from
another Mac), or a tunnel the system does not list make the route unavailable. Never routed into a tunnel: the VPN
program's own connection to its server and port (the configured VPN services, `VPNServer`), any connection of a VPN app
or its extensions (its bundle or signing identifier is the provider a VPN service names, or starts with it and a dot), any
connection of a system extension, and a connection an applicable **Allow** rule marks **Allowed without VPN**; such a
connection is routed by no rule. Saved, a named service is kind `vpn` with its `service`, and Any VPN is kind `anyVPN`; kind
`vpn` without a service (what an older build saves back) is a route this version does not know, so it never widens to any VPN.

*Agreement with the VPN conditions* (`RoutingTable.judge`). The filter sees a flow on the interface the system would
send it through, so a split tunnel's flow looks like en0, and **Only through VPN** or **Block connections outside a VPN**
would deny it. The filter therefore judges a flow by the tunnel instead (it is logged on it) only when all of these hold:
the strongest applicable route rule (as above, the verdict aside) routes it through a VPN with **Block**, the flag is on,
routing is on, the filter is on and not paused, the transparent proxy intercepts (the system applied its settings; not
while it starts, after its settings failed or once it stopped), the service is connected now, and the socket is TCP or UDP
to a port other than 53 (the socket's own protocol: ICMP, raw IP, GRE, ESP and port 53 never reach the proxy). The proxy
then routes it by the same rule: through that tunnel or, when it cannot, closed; a flow the filter let out this way is
never declined to go directly, even when the proxy cannot identify it, and is relayed only through a VPN's tunnel. The
filter enforces this itself (`OpenFlows.admit`): it admits only a flow it lets through or asks about, denies one the proxy
already declined (the proxy may see a flow first), admits nothing more while 4096 admissions wait (fail closed), and drops
a flow the proxy has not taken 2 seconds after it was let through, by a clock that setting the time does not move. A flow the proxy closes this way shows as blocked in
the log. In every other case nothing changes and the flow is judged by its own interface, so the kill switches deny it: a
route with **Connect directly** could leave directly, so it never counts as through the VPN. The rules see the
rewritten request.

**When nothing is routed.** Routing switched off (**Settings > Protection > Route connections by rules**, on by default), the
filter off or paused, an incoming connection, a connection that is denied, or no applicable Allow rule carrying a route or
a class and the application has no speed limit (section 10), or a loopback connection (it stays on the Mac). Monitoring mode routes, since it lets everything through (D7). The proxy is set up only while the switch is on and
an enabled rule carries a route or a class, so without such rules it cannot touch any traffic.

**When the route cannot be used** (`Rule.routeIfUnavailable`, D3): the interface is not up, the proxy or the other server does not answer, the rules stop the other server,
the transport cannot go that way (the proxies carry TCP only, so UDP and QUIC count as unusable), or the relay is full
(`RoutingTable.maxRelays`). By default (`direct`) the connection then goes directly, keeping its service class (TCP
only, see below). With
`block` (the per application kill switch, "via en0 only" in the title) the proxy closes it instead. Only a rule that
asks for it can make routing drop traffic; the filter's verdict and log stay as they were. While the proxy does not
intercept (not set up yet, starting, its settings failed), the filter denies such a connection itself
(`RoutingTable.judge`): a TCP or UDP connection to a port other than 53 whose route, on either name it is
judged by, is a kill switch. When the proxy starts intercepting, connections a kill switch routes that are open end, as on
a rule change. A connection the proxy gets without the audit token of its program is judged by the program the filter
identified for it. When neither can name the program, the proxy closes it only if an enabled kill switch rule could hold
it whatever its program (`RoutingTable.killSwitchForUnknownProgram`): what is known must match (port, transport,
direction, an address condition against the address, a name condition against its name or the other name its address
was looked up for), and what is not known counts as matching (the program, a name condition when no name is known, as
with encrypted DNS, a port group, an interface the proxy cannot tell, a location without a country lookup). Any other
such connection is let go directly, as no rule that could match it routes it.

**Link quality switch** (`Rule.routeFallback`, off unless a rule carries it). A rule that routes through an interface may
name a second interface and limits: "when en0 is poor (latency above N ms or loss above N percent) use en14". The app pings
the gateway (router) of each interface involved, one echo bound to that interface every 5 seconds, only while such a rule is
enabled and routing is on; nothing goes to the internet. Over the last 30 seconds, with at least 3 probes, the link is poor
when the mean latency of the answered probes is above the latency limit, or when the share of unanswered probes is above
the loss limit and at least 2 were lost. It is silent, and so poor whatever the limits are, when nothing was answered, or
when it had an IPv4 router and has none in two rounds in a row (cable pulled, lease gone). One round without a router
changes nothing, and an interface that never had one since the rule is watched is not judged.
The rule moves to the fallback as soon as the primary is poor and the fallback is measured and not poor itself, or
when the primary is silent and the fallback answers, however badly. It moves back
after the primary has been good for 60 seconds without a break, or at once when the fallback is silent and the primary
answers, however badly. A fallback left because it was silent is used again only after 60 good seconds of its own, or at once when
the primary is silent, so two bad links do not take turns (`rust/src/links.rs`). The app sends the set of rules on their
fallback with the configuration (`Configuration.linkFallbacks`); for those rules `RoutingTable.route` gives the fallback interface as `target`
and keeps the rule's own route as `primaryTarget`. Only **new** connections use the new route: a relayed connection is ended
when the rule's own route, fallback or class changes (`shouldEnd` compares `primaryTarget`), never by the switch itself. The
fallback is a preference: when its interface is down the rule's own route applies, and the rule's "if the route is
unavailable" choice governs when that is down too. A rule for a proxy route has no switch. The rule inspector shows which
link is in use with the last latency and loss, and each switch is written to the audit log ("route switch").

**Priority applies to TCP only.** A UDP or QUIC connection whose rules set a class but no route is declined and goes
directly, unmarked (one that is relayed for a speed limit is marked too): relaying real time datagrams adds jitter, and macOS cannot mark them without the relay. A routed UDP
connection keeps one local port for all its destinations (calls and games rely on it to get through NAT).

**Which name routes.** The proxy names the server as the filter does (section on names the system resolver backs,
`HostAttribution`): the name the program claims, judged next to the system resolver's name for the address. The route
comes from the name whose verdict is stricter, else the claimed one, and a kill switch on either name holds, so a
connection by bare address does not slip past a kill switch for its host. A UDP socket that sends to other destinations
is routed as its first destination decided; a datagram to a destination whose own rule is a kill switch for another
route is dropped.

**Changes** (D6). A rule edited, a schedule opening or closing, a timed rule running out, routing switched off or a pause:
a relayed connection whose route, fallback or class is no longer what it was opened with is ended by the proxy, so a
kill switch cannot be bypassed by a relayed connection opened earlier. A relay to a known network also ends when its
profile's networks change (one unpinned, the profile deleted). Call or game mode and the daily data limit stop only new
connections, so they end no relay. An open connection the proxy did not relay
(declined, or opened before the proxy started) is ended by the filter when a kill switch rule now routes it; other
declined connections are not moved.

**What the log shows.** The log and the Network Monitor record how a routed connection really left the Mac, as the proxy
found out (`RouteOutcome`): "via en0" with the interface it actually bound (not the interface the connection was first seen
on, which is where the system would have sent it), "direct, en0 unavailable" or "blocked, en0 unavailable", and the rule that
set the route (it need not be the rule that decided the connection). A connection no rule routed shows nothing. The filter
reports it after the connection is opened; an older filter reports nothing.

Credentials for the proxies are not supported in this version. The title names the route in words: "Allow node → any
server via en0", "via en0 only", "with Background priority".

## 10. Limits per application
An application may have a **daily data limit** and a **speed limit** (Applications, inspector, Limits; stored in
`AppSettings.appLimits`, so backups and settings export carry them).

**Daily data limit.** Bytes sent plus received by the application since local midnight, from the traffic ledger's daily
bucket (`DataLimits.used`; the key is local midnight, so a new day starts from zero, 23 or 25 hours long at a clock change).
Three levels: below the warning threshold (**Settings > Protection > Warn at ... percent**, 80 by default, 50 to 95), at or
above it (a **Data use** finding, once per day and level, with a notification when notifications about threats are on), and at
or above the limit (**reached**: a second finding, and the block below). The tools inside the application's bundle are the
same application as for a Deny rule.

**The block** (`Verdict.Source.dataLimit`, reason "Data limit reached: ... until 00:00"). The app counts the use every few
seconds and puts the applications that reached their limit in the filter configuration (`dataLimited`), with the time the
block ends (`dataLimitUntil`, the next local midnight). The extension evaluates it itself:

1. Pause and filter off (sections 4 and 5) come first: while protection is paused or the filter is off the limit does not
   block. Monitoring mode (IDS) reports it (`wouldHave: deny`) and lets the connection through. Lockdown is unaffected: it
   denies anyway, with the same source for a limited application.
2. Call or game mode comes next, then the data limit, then the VPN kill switch and the rules. So an over-limit application is
   denied **even by its Allow rules and priority rules**, and a Deny, Ask or Continue rule cannot make it any less blocked.
3. Only **new outgoing** connections are denied. Connections already open go on (as for call mode), incoming connections and
   loopback are left alone.

**Lifting.** The user can lift the limit for today (inspector, **Lift for Today**): the application leaves the list until
midnight, and the limit applies again the next day. Setting a new limit clears the lift. A limit that is raised above the use
unblocks at once.

**With the app closed.** The extension cannot count traffic itself, so the use stops being counted while eNGF is not running.
The block that was pushed holds until its expiry time even if the app quits, and ends at midnight by itself (an expiry in the
past, or more than two days ahead, blocks nothing: the configuration crosses the XPC boundary and is not trusted). An
application that reaches its limit while eNGF is closed is not blocked until eNGF runs again.

**Speed limit.** A download and an upload rate (bytes per second) per application (`SpeedLimit`, in the configuration as
`speedLimits`). It needs **Route connections by rules** on, since the transparent proxy enforces it: an application with a
speed limit has its allowed outgoing **TCP and QUIC** flows (UDP port 443) relayed (`RoutingTable.route` returns a decision with `speedLimit`, even
when no rule routes or sets a class), and the relay paces each direction with a token bucket (`rust/src/pacing.rs`, time
injected) shared by all flows of the application, the tools inside its bundle included (`SpeedLimiter`, `SpeedLimit.sharedKey`), so two connections together stay under the limit. The burst
is a quarter of a second of the rate and the average holds whatever the chunk size.

* A speed limit never changes a verdict; a denied connection is not relayed for it. A route or class on a rule applies as
  before and the limit rides on the same relay; when the route cannot be used the connection goes directly and is still paced.
* **QUIC shares the limit with TCP**, so a browser cannot get around it. Nothing slows the sender of a datagram but delay or
  loss: a flow keeps at most a quarter of a second of the rate waiting per direction (`Allowance`, 16 KB to 1 MB),
  the application at most half a second of it, and the rest is dropped, so QUIC lowers its rate. Next to many TCP
  connections datagrams can count on half of the rate (`Limiter::datagram_delay`); together they stay under the limit, but for one
  chunk (a quarter of a second of the rate at most) per TCP connection when the datagrams start.
* **Other UDP is limited only when chosen** (`SpeedLimit.includesOtherUDP`, **Limit calls and games too (UDP)**, off by
  default): the relay adds jitter, sends from another local port and only takes answers from addresses the application sent
  to, which calls, games and direct connections between two devices may not survive. The first destination of a socket
  decides for all of it: a call that starts on port 443 is limited, a socket that starts elsewhere is not. A destination
  the rules deny gets nothing. With half of all relays in use new UDP flows go directly, without the limit. Multicast, broadcast, DNS on port 53 and
  loopback are never limited.
* Changing or removing a limit ends the relayed connections opened with the old one (section 9, "Changes"), so they restart under the
  new limit. A speed limit alone never makes the proxy drop traffic: if the route or relay is unavailable the flow goes directly.

## 11. Connection rates and scans from this Mac

Counts new connections **per program**, in the app (`ConnectionRateTracker`, pure, time injected, in `Alerts/ConnectionRates.swift`).
Everything is off by default (Settings, Protection, Connection Rates). eNGF sees flows, not packets: a connection is one the
filter reported as new.

* **Counting.** The same per-connection deltas the attack-pattern engine uses (`PatternFeedCursor.delta`) are fed once per
  housekeeping pass, for outgoing connections only. Loopback, multicast, broadcast and unspecified addresses never count; the local
  network does. The tracker keeps at most 256 programs and 4096 events each, so a flood reads too low rather than costing memory.
* **Rate limit.** More than N new connections of one program inside a window (10 to 10000, default 300; 10, 30, 60 or 300 seconds,
  default 60). **Warn** raises a Connection Rate finding. **Block** also installs a temporary Deny rule for the program
  (`Connection rate limit: <name>`, outgoing, any server, a priority rule, marked as a temporary decision so the menu bar lists
  and cancels it) that lasts 1 to 1440 minutes (default 10). The filter enforces it from its saved configuration with the app
  closed. It is an ordinary rule: it never allows anything, a Pause or monitoring mode lifts it as for any rule, and the user may
  delete it. Apple's own software is only warned about, never blocked, and eNGF itself is not counted. A running block is not made
  twice. After a network change nothing is counted for two minutes, because every program reconnects at once.
* **Scans.** One program contacting 20 distinct ports of one host, or one port on 24 distinct hosts of one subnet (/24, /64 for
  IPv6), within 30 seconds raises a Scan From This Mac finding. Web and DNS ports (53, 80, 443, 853, 8080, 8443) need three times as
  many hosts. A scan finding never blocks.
* **Relation to the attack-pattern detectors.** Those count per remote address, from every program together (connection burst,
  port scan), and are fed only connections to the outside. This section counts per program. They share the counting, so nothing is
  counted twice, and a finding is dropped when the per-address detector already reports the same thing: a port scan of a host
  already confirmed as one, and, in Warn mode, a rate finding whose connections mostly went to one host with a confirmed burst.
  The temporary Deny rule of Block mode is not affected by that.
* **Automatic blocks of the attack-pattern detectors.** A connection burst from this Mac to one server (outgoing) is reported and
  never blocked automatically: it is an application at work, and the address is often shared by many services. Only patterns
  aimed at this Mac and the other kinds (port scan, password guessing, exfiltration burst) can install a temporary Deny. Denied
  outgoing connections are not counted at all: retries against a block are the block working, not new evidence.

Verdicts: this adds no verdict source. The Deny rule is an ordinary rule, so precedence (sections 5 to 7) is unchanged and
`RuleEngineTests` needs no new case.

## 12. Protocol must match the port

An option under Settings, Protection, Inspection (**Block connections whose protocol does not match the port**, default off,
needs **Identify protocols**). Identification already reports a mismatch as a Protocol Does Not Match Port finding. With this
option on, the filter also ends the connection.

* The table is `expected` in `rust/src/protocols.rs`: 443 (also 465, 853, 993, 995, 8883) TLS, UDP 443 QUIC, 80 HTTP,
  22 SSH, 53 DNS over TCP, 21 FTP, 25 and 587 SMTP, 110 POP3, 143 IMAP, 445 SMB, 1883 MQTT, 502 Modbus, 3389 RDP or TLS. A port not in
  the table expects nothing. Only what `identify` recognises from the first bytes counts; on TCP 443 anything that is
  not TLS is a mismatch. `is_mismatch` there decides. 102 (S7comm) and 4840 (OPC UA) expect nothing, but both
  protocols are recognised, so on a port of the table they are a mismatch.
* **It only tightens.** The check runs on a flow the rules already allowed (`FlowInspection`, after the verdict) and can only end
  it (`Step.dropMismatch`); it never allows something a rule denies. It ends nothing in monitoring mode, during a pause or with the
  filter off (`mayDrop`), where it reports only.
* Apple's own software is exempt when its data is merely not recognised (it often uses its own framing on 443); an identified
  mismatch still ends it.
* A connection ended this way shows as blocked with the reason "Protocol does not match the port: ..." and
  `Verdict.Source.protocolMismatch`. No per-rule or per-app exception exists; the option is all or nothing, so leave it off when a
  program uses a port for a protocol of its own.

## 13. Byte patterns of own applications

An own application (a host group of the kind Own Application) may carry up to 8 byte patterns (64 in a whole configuration). A
pattern is hex with `??` for any byte, 1 to 64 bytes with at least one byte that is not `??`; an offset, or a range of offsets
for where it may start, inside the first 2048 bytes (default 0); and a direction: **Sent** (the first data this Mac sends) or
**Received** (the first data it receives). Parsing is strict (`BytePattern.parse`): anything else, including an odd number of digits,
`0x` prefixes, other separators, a pattern of only wildcards or one that cannot fit in the window, is refused with a message.

Rules are decided before the first data arrives, so a pattern can never allow anything. It is a way to **tighten** only:

* **Allow rules ignore patterns.** An Allow decision is made without data, and a pattern is a reason to end a connection, not to
  admit one. A rule other than Deny that names the object uses its servers and ports as in section 2 and nothing else.
* **A Deny rule that names the object** denies the connections that match its servers and ports at decision time, exactly as before.
  In addition, for a connection some other rule allowed, the filter ends it when a pattern of that object matches the first bytes
  (`FlowInspection.Step.dropPattern`). For this the Deny rule applies to the connection in everything but its server: application,
  direction, port, protocol, interface, schedule, lifetime and so on (`RuleEngine.bytePatterns(for:now:)`). The object's own servers
  and ports are not required, because the pattern reads the protocol and not where it goes. Two objects can apply to one connection.
* **Same guarantees as the mismatch check (section 12).** It runs after the verdict, only with **Identify protocols** on, never in
  monitoring mode, during a pause or with the filter off (`mayDrop`), and only ends a flow. Without a pattern hit nothing changes.
  The check follows the mismatch check and precedes the inspection rules.
* The pattern is compared with the first data of its direction that the filter reads (at most the first 2048 bytes of it). The
  filter does not hold a flow to wait for more, so a pattern that reaches past a short first read does not match.
* **Bounded scan.** `CompiledBytePattern.matches` tries each allowed start position once with a masked comparison; there is no
  regular expression and no backtracking. A call costs at most (2048 - n + 1) * n comparisons for n bytes, at most 127,168 for the
  longest pattern. With at most 64 patterns in a configuration that is under 8 million comparisons for one direction of one
  connection, and in practice a position fails at its first byte.
* A connection ended this way shows as blocked with the reason "Byte pattern of <object>" and `Verdict.Source.bytePattern`.
* `ConfigurationValidator` refuses a configuration with more than 8 patterns in an object, more than 64 in all, a pattern that
  cannot be read or is not in canonical form, or patterns on anything but an own application, so the filter keeps its previous rules.
  A pattern that does not read matches nothing; it never widens a rule.

## 14. Applications exempt from intrusion prevention

Settings, Protection, Inspection, **Never dropped** lists applications whose connections a rule marked Drop never ends
(`InspectionSettings.exemptApps`, at most 500). The Network Monitor inspector of a connection dropped this way offers
**Never Drop for <app>**.

* **Only prevention.** Detection still runs and reports the match as a finding; the mismatch check (section 12) and byte patterns
  (section 13) are not affected. Rules and their precedence are unchanged.
* An application is matched as a rule's application (`AppRef.matches`): by signature, only with a valid signature of the team the
  entry was made for, so a program that claims the bundle identifier is not exempt. The filter decides per flow
  (`FlowInspection(exemptsPrevention:)`).
* It lowers protection: adding one is refused while Settings are locked, a settings backup without keys keeps this Mac's list, and
  Restore Everything names each new entry first.

## 15. Weak negotiated TLS

Identification reads the server's first bytes of every TCP connection this Mac opens. When they start with a TLS ServerHello,
`TlsServerHello.parse` reads the version the server chose (the `supported_versions` extension when present, otherwise the
legacy field) and the cipher suite. Nothing is decrypted. A ServerHello is weak (`TlsServerHello.weakness`) when it chooses:

* SSL 3.0, TLS 1.0 or TLS 1.1 (or anything older), or
* a cipher suite that encrypts nothing (`*_WITH_NULL_*`, and the integrity-only TLS 1.3 suites of RFC 9150), is export grade
  (`*_EXPORT_*`) or uses RC4 (`*_WITH_RC4_*`), as listed in the IANA TLS cipher suite registry.

Such a connection raises a Weak TLS Negotiated finding naming the program, the server and what was weak. An option under Settings,
Protection, Inspection (**Block connections that negotiate weak TLS**, default off, needs **Identify protocols**) also ends it.

* **It only tightens**, with the guarantees of section 12: it runs on a flow the rules already allowed, can only end it
  (`Step.dropWeakTls`), and ends nothing in monitoring mode, during a pause or with the filter off (`mayDrop`), where it reports only.
  The check follows the mismatch check and precedes byte patterns and the inspection rules.
* The connection ends when the ServerHello arrives, before the client sees it, so nothing is sent over the weak session.
* Only connections this Mac opened, over TCP, are judged; QUIC always uses TLS 1.3. A ServerHello that is not whole in the first
  2048 bytes the filter reads, that does not start the server's first record, or that does not parse, is not judged, and the
  connection goes on.
* The exemption from intrusion prevention (section 14) does not apply: it is about rules marked Drop, and this is a separate
  option, like the mismatch check. Leave the option off when a program has to reach an old device.
* A connection ended this way shows as blocked with the reason "Weak TLS negotiated: ..." and `Verdict.Source.weakTls`
  (`weak_tls` in `engfctl explain`). Like every Settings change, switching the option needs unlocked Settings.

## 16. Risky changes: put back unless kept

A change that can cut this Mac off (a remote session over Screen Sharing or SSH, or DNS stopped by a broad Deny) is applied at
once and put back by itself unless the user chooses **Keep Changes** before the deadline. `RevertPlan` (ENGFCore/Engine/RiskyChange.swift)
is a pure function of the configuration before and after. A change is risky (`RiskyChange`) when it newly turns on:

* Lockdown;
* Silent Deny, with the same profile in force (a mode that comes with another profile, switched by a network or a schedule, is the
  profile's choice; the profiles for no VPN and unknown networks are not looked at);
* the VPN kill switch;
* an enabled Deny rule for every application to any server, outgoing or both, whatever its port and protocol (so a Deny of port 53
  for everything counts), not narrowed by named countries, parent, script, user, VPN, exit country or a blocklist exception
  (`Rule.riskyKind`). "Every country except" counts, and so do a Deny for one interface and one for programs of verified developers
  only: the first can be the only way out, and Apple's own programs (Screen Sharing, SSH, DNS) are verified. Its rule group is not looked at: a rule in a group that is off now still counts;
* an enabled Allow rule that routes (**Route via**) and blocks when its target is not available.

The plan puts back only the risky part: the switch as it was, the earlier version of a rule that became risky, and a new risky rule
switched off (kept, so the user sees it). Other changes made at the same time, or later in the same window, stay.

* **Setting.** Settings, Protection, Risky Changes: **Undo risky changes unless kept**, on by default, with **Time to keep a change**
  (30 seconds, 1, 2 or 5 minutes, default 1 minute). On by default because it only ever brings back the earlier, less restrictive
  state the user had, never blocks anything itself. Both stay with this Mac (`keepingLocal`). Switching it off needs unlocked
  Settings like any setting; a window already open goes on.
* **Two timers.** The app sends the window (`RevertWindow`: id, deadline, the kinds it guards) with the configuration. The filter
  makes its own plan from the configuration it enforced before (`RevertGuard.receive`), keeps window and plan in its saved
  configuration, and puts the change back at the deadline (`RevertGuard.expire`, checked at the deadline and every five seconds),
  saves that and sends `Event.configurationReverted`. The app keeps the same window and plan in its database and acts on its own
  timer, on the filter's event, or at launch when the deadline passed while it was closed. So the change is undone even when the
  app hangs or is closed, and after a restart of the extension or the Mac.
* **At the boundary.** A deadline more than 10 minutes ahead is cut to 10 minutes, and one that lies so far ahead later on, since the clock was set back, counts as passed; an update carrying a plan of its own is refused
  (`ConfigurationValidator`), and an unknown kind does not decode. Everything else is validated as any configuration.
* **Resent.** An app that sends the change again after the deadline (it reconnected, or was not told yet) gets it put back at once
  and is told again. The digest the heartbeat compares stays the one of the app's update, so the app does not resend before it
  hears of the revert.
* **Keeping** sends the configuration without a window; the filter takes that as kept. Changing the risky part back by hand closes
  the window too. A new kind of risky change while the window is open restarts the time.
* **Settings lock.** Keep Changes and Revert Now work while Settings are locked: keeping leaves the stricter state, and putting back
  is the safety itself, so it must never wait for an unlock.
* **Monitoring only, pause, filter off.** The window works the same (the configuration is put back), and the timer blocks nothing by
  itself.
* **Not asked about.** Lockdown, however it is turned on (by the user, a critical finding, a widget, Shortcuts or the command
  line), opens no window: it is the panic switch, and one that lifts itself after the countdown while nobody is at the Mac would
  defeat it. `RiskyChange.lockdown` stays in the core for decoding and tests; the app never guards it (`guardedRiskyKinds`).
  Other risky changes from the command line do open a window, and `engfctl risky keep` keeps it.
* Every step is in the audit log (`risky change`); a revert that was not chosen also raises a notification and a message.

## 17. Rules of a report on a new application

Reports on new applications (Settings, Alerts) add only ordinary rules to the default group, seen and edited like any other.

- **Let through while watched** (off by default): an Allow rule for the application, outgoing, to any server, that ends with
  the watching. More specific denies, blocklists and kill switches still win. It is not made for an application that has
  rules of its own, nor when a rule that asks or denies for any server (by country, network, protocol, developer, group, or
  who started it) could be about the application (one that covers helpers always could), since a rule for one application comes before those. It does pass over a rule that asks about or denies everything,
  but not one that blocks unless allowed. A rule added
  later that would be passed over ends it at once. From top to bottom it goes above a rule that asks about or denies everything, and is not made at all
  when a rule or list below its place blocks something, since that block would no longer be reached. An alert with a
  suspicion (an invalid signature, passwords read) is still asked. Turning the option or the reports off removes it.
- **Block until answered** (off by default): a priority Deny rule for the application from the end of the watching until its
  report is answered or removed, so it beats what alerts allowed meanwhile. It is in the group New Applications, which eNGF turns on in every profile with each new block, at its start and after Undo, and
  holds for the next build of an unsigned application too. Like every lasting rule it does not cut open connections. When Undo, an import or a backup brings such a
  rule back, its report comes back to Quarantine too. Clearing the history or removing a watched application behind the settings lock does not avoid it.
- **Make Rules** (one step for Undo): one rule for each server set to Allow or Block, and one for every other server when that is not Ask. A
  server set to Ask gets an Ask rule only when the rest is allowed or blocked. The suggestion never makes a rule by itself. What a reputation service says of an
  address many sites share (known content delivery ranges, or a service that says so; never by the host name) is shown and changes no suggestion; the mentions OTX counts suggest Ask, never Block. An
  earlier plain rule of the same application for that server, or for a host or port of it, that decides otherwise is
  replaced. Lists and other rules are kept: a Block, or an Allow the user chose, becomes a priority rule, or from top to
  bottom goes above them. A chosen Ask never becomes a priority rule, so that a later answer counts; when it cannot take
  effect, eNGF says so. An Allow or Ask left as suggested overrules nothing. While the settings are locked only a report that makes nothing but Deny rules is accepted.

## 18. Subscribed rule groups

A rule group can follow a `.lsrules` file at an HTTPS address (`RuleGroupSubscription`). Someone else writes that file, so eNGF takes
only what blocks:

- Deny rules and lists of servers. Allow and Ask rules, rules the file has turned off and rules eNGF cannot express (also a list with a
  program, port, protocol or direction) are counted in the preview and left out.
- Nothing that would cut the Mac off (`RuleGroupReach`): for every program, and for the programs macOS needs for names, addresses, networks,
  VPN, certificates, time and updates, no rule for any server, a whole top level domain, a range larger than /8 (IPv4) or /16 (IPv6), or any
  address or range that touches the local network (private, carrier, link local, loopback, multicast, unique local): it often holds the router and
  the DNS server. Ranges for the same program that together cover more than a third of the IPv4 addresses, or more than eight /16 blocks of IPv6 (no one country uses more), are all left out. A range of NAT64 addresses (64:ff9b::/96) counts as the IPv4 range it stands for. Rules that name
  eNGF or its extensions are never taken. A rule may take everything from any other program, telemetry services of macOS included.
- Priority is never taken: it would beat the user's own Allow rules. The rules are otherwise ordinary Deny rules and compete by
  specificity (section 2).
- Lists become one blocklist, kept with the group (section 3). Once a file has more than 500 rules for any program to one server each, those
  go into it too, but none that sits in a separator of its own or was taken out of the group's, which the list would not follow. In top to
  bottom order a list blocks at its own place, so nothing moves: rules stay rules up to 5,000, and the preview says how many did not fit. A
  group that already keeps such rules in its list goes on adding new ones there. A file with more than 5,000 other rules is refused. A host group would need no list, but the engine reads its entries one by one
  and builds them again with every change of the rules: with 100,000 names 1.2 s against 8 ms for a list, and 0.2 ms against 0.01 ms per connection.

The blocklist applies only where its group does: not while the group is off, made for another Mac, in a separator that is off or
outside the separator's schedule, or missing from the profile. In a separator of its own with another schedule, both must be open. Turning the group on or off in a profile does the same with the list. On its own the list
can be turned off, set to report only or removed, and stays that way.

An update (every week, or as often as chosen for the blocklist) compares by condition and changes only rules the subscription made. A rule
turned off stays off, also when the file drops it and brings it back. A rule the user gave anything of their own (a name, a note, a schedule,
priority, another server), moved to another group or deleted is theirs: it is neither changed nor made again. A rule becomes an entry of the
blocklist only while that list blocks as much as the rule does. Taking a rule out of the file takes back that block and nothing else. The group keeps its content
when the download fails, holds nothing to block, or holds less than half of the items it had (from 10 up); such a smaller file, and every
change while Review blocklist updates is on, waits until the user takes it with Update in the group's menu.

With the settings lock on, subscribing and updates that only add blocks are allowed. Taking an update by hand that removes a block, and deleting the
group, need the settings unlocked. Updates that come by themselves go on, as those of blocklists do. Subscribing, updating (with the
names of up to 20 removed rules) and deleting are in the audit log. Undo starts anew after each of them: a step back would leave the rules and
the subscription's account of them apart.

Replacing all rules with an archive that has the group, too, keeps the subscription: rules the archive does not have were not deleted by the
user, and come back with an update at once.

A backup holds the subscription with its rules. Rule sync leaves both out, because each Mac would otherwise offer the other every
weekly change: subscribe on each Mac. Rules the user adds to the group or takes over are synced as usual.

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
Instead of `schedule`, `days` (`"mon,tue"`) and `hours` (`"18:00-06:00"`) take the schedule with these times, or make it with the rules. A `tag` is written as text (JSON escapes
cover quotes and spaces), is compared as the engine does (lower case, white space collapsed), and must be carried by at least one
application group; an empty tag, one over 40 characters or one no group carries refuses the paste.

| Editor tab | Field | Values |
|------------|-------|--------|
| Action | `blockUnlessAllowed` | `true`, for a rule that asks |
| Action | `lifetime` | `forever`, `untilQuit`, `untilLogout`, `untilRestart`, `1m`, `5m`, `10m`, `15m`, `30m`, `1h`, `2h`, `24h`, `1w`, `30d` |
| Action | `until` | `2030-01-31 18:00` or ISO 8601, in place of `lifetime` |
| Action | `schedule`, `duringSchedule` | schedule name; `allow`, `deny` or `ask`, left out to apply the rule only then |
| Action | `enabled`, `priority` | `true`, `false`; `priority` not while rules are read top to bottom |
| Application | `app`, `appGroup`, `tag`, `appleServices`, `developer` | at most one: path or bundle identifier, group name, tag, `true`, team identifier |
| Application | `identifyBy`, `anyVersion`, `allowUpdates` | `signature` or `path`; `true`; `true` |
| Application | `includeHelpers`, `verifiedDevelopersOnly` | `true`; `includeHelpers` for `app`, `appGroup` or `tag` |
| Application | `runBy` | `me`, `system` or a user id |
| Application | `script`, `startedBy`, `throughOthers` | script path; path or bundle identifier; `true`, only with `startedBy` |
| Connection | `direction` | `outgoing`, `incoming`, `both` |
| Connection | `domain`, `host`, `address`, `regex`, `network`, `hostGroup` | at most one; `network` is `localNetwork`, `onLink`, `multicast`, `broadcast` or `bonjour` |
| Connection | `port`, `portGroup` | `443` or `"8000-8080"`; group name |
| Connection | `protocol` | `tcp`, `udp`, `icmp`, `any` |
| Connection | `vpn` | `required`, `exempt` (Allow only) |
| Connection | `interface`, `interfaceName` | `wifi`, `ethernet`, `vpn`, `loopback`, `other`; a name such as `en0` |
| Location | `countries`, `exceptCountries` | list of country codes |
| Details | `group` | rule group name, left out for the group on screen |
| Details | `onlyThisMac`, `notify`, `capture` | `true` |
| Details | `sound` | the name of a system sound, for example `"Glass"` |
| Details | `addServerTo`, `addApplicationTo` | host group name, application group name |
| Details | `name`, `notes` | text |

An unknown field, an unreadable value or a field that would change nothing refuses the whole paste. A rule its group
already holds is not added twice.

## Importing OpenSnitch rules

Settings, Privacy & Data, Import from OpenSnitch reads the JSON rule files of OpenSnitch (one object or an array per file). Only conditions that mean the same on a Mac are converted: `dest.host` (simple, or regexp, which becomes a regex server wrapped in `.*(?:...).*` because OpenSnitch matches anywhere in the host), `dest.ip` and `dest.network` (a network or address), `dest.port` (one port) and `protocol` (TCP, UDP, ICMP). A `list` operator is every entry together; two conditions on the same field are refused. `reject` becomes Deny, `enabled` is kept. `precedence` is ignored (an imported rule is never a priority rule), and a rule left matching every application and every server with no port or protocol (an operand `true` alone) is not imported. Everything else (process, user, command, interface, list files, ranges, network aliases, temporary durations) is reported as not imported. Imported rules go to the group "OpenSnitch Import" and wait as unapproved. Rules identical to ones you have are skipped. Precedence is not affected.

## Deleting rules while the settings are locked

With the settings lock on (Settings, General), deleting a rule or a rule group needs the settings unlocked first, as
removing a blocklist that is on does. This holds for an Allow rule too: besides deciding, it can hold a kill switch,
a VPN or exit country condition, a route, a schedule or extras whose removal lets more through, so eNGF does not try
to tell a deletion that tightens from one that loosens. It covers one rule, several, a rule group, an application,
host or port group deleted together with the rules that use it, unblocking a service or an app's trackers, the
temporary decisions in the menu bar, Undo after Allow All, Replace All Rules from a file or a snapshot import, rule
sync deletions and `engfctl rules delete` and `group delete`. Refused, nothing is deleted and eNGF says the settings
are locked. An application group with tags is not deleted either, as rules may cover its programs by a tag. Adding rules,
merging a file and blocking a service stay allowed. A file is refused as a whole when it brings an application group with
tags or anything rules or profiles name already (a host group or network object only when a rule that is here names it). Rules that end by themselves (a time,
Until Quit, a session) still end, and withdrawing an Allow Similar answer, which only takes back the Allow just made,
is not refused. Managed rules from a configuration profile are never deleted from the app.

### Turning off and editing while locked

The lock also refuses what has the same effect as a deletion, as it does for turning a blocklist off: turning a rule,
a rule group or a separator off, taking a rule group out of a profile, and any edit of a rule or rule group that may
let more through (`RuleTightening`). Allowed while locked are turning on, adding a group to a profile, a new name,
notes, color or place in the list, approving a rule, a stricter action (Allow to Ask or Deny, Ask to Deny; never to or
from Continue), priority for a Deny or taken from an Allow, and a Deny that lasts longer. Six things limit that,
since beside other rules such an edit could let more through (`TighteningAgainstEngineTests` asks the engine about random ones):

* An Allow that routes (a route, its fallback, a service class or what happens when the route is unavailable) keeps its action
  and its priority while locked. The strongest Allow chooses the route and its kill switch ("Routing and priority"), and a
  narrower Allow may still let the connection through, then directly.
* An Allow marked Allowed without VPN keeps its action, since it keeps its connections out of every tunnel. Only through VPN and
  an exit country hold whatever the rule does, so on their own they limit nothing here.
* An Allow for verified programs only that also has Only through VPN or an exit country keeps its action. While it allows, it holds a
  program whose signature is broken to that condition too; a Deny or Ask for verified programs does not know such a program.
* An Allow becomes Ask only when it is for any application, without Started by, a script or helpers. For one application an Ask also
  covers the tools in its bundle and more ("Tools inside application bundles"), and would ask about what a wider Deny refuses.
* A Deny gets priority or a longer life, and an Allow loses priority, only when the rule does the same on its schedule.
* A rule that adds servers or applications to a group keeps what it does: it would fill the group at other times.

Bulk Edit and Restore Built-in Rules follow the same test. Every other change counts as loosening, also one that would in fact narrow a Deny or limit an Allow: a condition, the group a rule is in, a
schedule, a lifetime, a kill switch, a route, extras, the Mac a rule or group is for. Application, host and port
groups decide through the rules that name them, which may allow or deny, so only renaming one is allowed while
locked. eNGF's own bookkeeping still goes through: rule extras adding servers or applications to a group, automatic
scanner and rate limit blocks, rules following an update of their program, the rule an alert answer makes.

Read top to bottom, a Deny moved down or an Allow moved up lets more through, so while locked no rule, blocklist or
separator is moved and the way rules are read is not switched; a rule just made is still placed where it decides.
By precedence (the default) the order decides nothing and stays free. Putting rules or rule groups into a separator,
or taking them out, and a separator's schedule wait for unlocking too, as does any change to a separator but its
name, color or being folded. Removing a separator waits as well: it lifts its switch and schedule from its rules.
Adding the automatic separator for temporary or unapproved rules waits only while rules are read top to bottom. A
schedule may only be renamed while locked: rules, separators, application groups and profiles follow it, and fewer
hours for a Deny or more for an Allow let more through.

Profiles: while locked a profile may get a new name or symbol, rule groups and blocklists turned on in it, a
stricter mode, Deny for incoming connections without a rule, and the local network set to not trusted. Anything else
waits, because another profile may come on or less be held back: Unknown connections looser, Incoming without a rule
allowed, the local network trusted or following the setting, when the profile switches (networks, Ethernet, hotspot,
VPN, its schedule), its place in the list (of several that apply, by schedule, network or data limit, the first comes on), the fallback,
the Mac it is for, its DNS resolvers. Binding a network to a profile and unbinding
it wait too, as do handing the fallback to another profile and deleting a profile (where it applied, the fallback then
does). Read top to bottom, approving a rule that the Unapproved section holds waits as well, since it is placed anew.

Where a decision would change an existing rule, the lock decides as for an edit: Allow on a blocked connection does
not make an existing Allow a priority rule or move it up while locked (Allow All stops at the first refusal), and a
decision from the Network Monitor does not change or move an existing rule.
