# engfctl reference

`engfctl` is the command line of the running eNGF. It ships in the app bundle and only talks to the app over a socket
that no other user can open. Turn it on in Settings, Privacy & Data, then link it onto your PATH:

```bash
ln -s /Applications/eNGF.app/Contents/Resources/engfctl /usr/local/bin/engfctl
```

## What it may do

| Setting | Allows |
|---|---|
| Allow engfctl to read and block (on) | Reading configuration (rules, groups, objects, profiles, blocklists, services, detections, DNS settings) and `block`. |
| engfctl may change protection and read history (on) | Everything below marked change or history. |
| Ask before engfctl loosens protection (on by default) | Nothing more: a change that may loosen protection waits for a yes in eNGF. |
| AI apps may read and ask for changes (MCP) (off by default) | Only `engfctl mcp`: reading, history included, and changes that each wait for a yes. See [MCP.md](MCP.md). |

Every command that changes something goes through the same `AppModel` call as the interface. It refuses while the
settings are locked (except `lockdown on` and `risky keep`, which only tighten), writes `command line ...` to the audit log, and ends
with the error the interface would have shown when the change is invalid. With the lock set to hide content, nothing
that shows rules, groups, profiles, history or findings answers; `status`, `mode show`, `settings get` and `dns show` still do.

Rule changes also appear in the audit log as `rule added`, `rule changed` and `rule removed`, as for any other change.

## The question before protection is loosened

Any program of yours can call `engfctl`, an AI agent or a script among them. So a change goes on by itself only when it is
sure to tighten protection. Everything else opens a question in eNGF, and `engfctl` waits up to 90 seconds for the answer.
The settings lock comes first: while settings are locked a change is refused without a question.

| Without a question | With a question |
|---|---|
| Everything that reads, `block`, `lockdown on`, `risky keep`, `resume`, `verify-audit`, `backup` | `lockdown off`, `pause`, `risky revert`, `profile use` |
| A stricter mode (allow, ask, deny in that order) | A less strict mode |
| `rules add` when every rule is a plain Deny; `rules edit` that is allowed while settings are locked, such as a stricter action (docs/RULES.md, "Turning off and editing while locked"), or that changes a name or note; `rules enable` of a plain Deny; `rules move --before` a rule of the same group, unless rules are read top to bottom | Every other `rules add`, `edit`, `enable` and `move`, and `rules disable`, `delete` and `import` |
| `group add`, `rename`, `group on` when its rules only block | `group off`, `delete`, `group on` with any other rule |
| New objects and schedules | Changing or deleting an object or a schedule |
| `blocklist on`, `service block`, `blocklist update` while automatic updates or their review are on | `blocklist off`, `service unblock`, `blocklist update` while both are off |
| `detection set` that only adds to it | `detection set` that turns off or weakens anything |
| `alerts answer ... deny` | `alerts answer ... allow` |
| `settings set` that turns protection or a notice on, keeps history longer, or turns `allow-incoming-from-local-network` off; `unused-rule-days` | Every other `settings set`, also `alert-timeout`, `resolve-host-names` and `switch-profiles-automatically`, where either value can loosen something |

A rule that is off counts too: making it anything but a plain Deny asks, since whoever turns it on later may know it by its
old meaning.

A command that would change nothing, or that names something that does not exist, is answered without a question. `capture`
asks for an administrator as before, and `restore` always asks, also with this setting off. Its question is the whole
difference between the setup now and after it. The two are compared field by field, and whatever the question cannot name is
refused with 77: restore it in eNGF's window. That is always so for an added or changed rule subscription, another order in
which rules are read, other hosts profiles, alert rules or answers to findings. A field without a text of its own is shown
under the name it is saved by. Only these may differ without being named, since nothing is decided by them:

- Rules: notes, last match and match count, time of the last change, place in the list.
- Colors and icons, folded sections, the category of an application group, notes on applications, the look of the menu bar.
- Blocklists: description, blocked today, time and errors of the last download, skipped lines.
- Saved log searches, and which offers were already made.

A list restored this way is downloaded whole the next time, and no rule comes back as newer than it is here.

eNGF finds some rules and groups by a text, and deletes, replaces or fills them later. `rules add`, `rules edit`, `rules import`,
`group add`, `group rename` and `restore` may neither set such a text nor take it away, with the question on or off, and are
refused with 77. A backup with a temporary or automatic rule that is not here any more is refused for the same reason.

- Notes: Let through while eNGF watches this new application, Blocked until its report in Quarantine is answered, Made from
  the report on a new application, Temporary decision, Blocks what a local AI model sends.
- Rule names that begin with: Auto-block, Connection rate limit:.
- Rule group names: My Rules, OpenSnitch Import, LuLu rules, Imported rules, Apple iCloud, and those that begin with
  Contained: or Only in.

The question is made of the change that will be applied, never of the words of the command. Names stand in quotes, since a
program can choose them, and beside them what decides: the entries of an object, the ports, the bundle ID, Team ID and path
of a program, and old and new values. Everything that lets more through is listed, the widest rules first. Of plain Deny rules
that stop blocking the number is shown and as many as there is room for, the oldest first, so a large group can still be turned
off and a rule a program just added cannot push out an older one. A question holds 17 rows and never scrolls. A change that needs more is refused with 77: make it in eNGF's window, for a rules file with Import there.

The question also lists the programs `engfctl` was called from when it connected. That list is for information: a program can
pose as another one, so nothing is decided by it. Don't Allow is the default button, and Allow can be pressed only after two
seconds in which the question was in front without a break. The two seconds start again when another application or window
takes the focus, when the Space changes, and while the window is covered or partly off the screen. While another application or window is in front, the question says to click it first. A window of another
application that covers all of the question and is only partly see-through cannot be told from a clear one. The rest of eNGF
stays usable meanwhile, and a connection that waits for an answer is shown above the question.

**A click by a program can answer the question while "Ignore remote and synthetic clicks" is off**, as it can answer a
connection alert. That setting is off by default because it also refuses your own clicks over Screen Sharing and other remote
control. A program needs the Accessibility permission of macOS to click. Turn the setting on if you do not work on this Mac
from afar.
With it on, only a click on the button itself counts, or the space bar after Tab moved the keyboard focus there. VO-Space of VoiceOver sends no key press to eNGF and does not count then: move
the keyboard focus to the button with Tab and press Space alone.

- No answer within 60 seconds, a locked screen, a display that is asleep, another user's session in front, or `engfctl` ending
  before the answer: a no.
- One question at a time. Another command that needs one is refused at once with 75.
- After a no or no answer the next question has to wait a minute, then two, four and so on: up to 30 minutes for the program
  that called `engfctl`, up to 5 for all others, and for shells, interpreters and other programs of macOS. When `engfctl` ended before
  the answer, the pause of that program grows the same way and is a minute for all others; when the program is a shell or not known, it counts as a
  no. When the screen was locked it is a minute each time. A yes or a restart of eNGF starts over. Commands that need no question go on.
- `restore` keeps to the same limits.
- Programs that connect to the socket and say nothing hold up no command: 32 requests may arrive at once, each within three
  seconds, and the oldest silent connection goes first. Commands still run one after another.
- If the configuration changed while the question was open, nothing is done and the command ends with 75.
- The audit log holds each question and its answer as `command line question`.

The setting can be turned off only in Settings, never by `engfctl`, a synced Mac or a restored backup. Shortcuts, widgets
and sync keep their own switches and questions.

## Output and exit codes

Every list and show command accepts `--json`: a list is a JSON array of objects, a single item a JSON object, with keys
sorted. Without it a list is tab separated lines without a header, a single item `name<TAB>value` lines. Text and CSV
show each value on one line: tabs, line breaks and runs of spaces become one space, and `�` stands for each control, direction or invisible
character. Scripts take names from `--json`, which has every value as it is, or name a thing by its identifier. A name copied from a list is found too;
one that several things show is refused, and the message asks for the identifier. An error message is always one line. `log query` and `alerts list` print CSV unless `--json` or `--format json`.
The text output does not guard against formulas (values that begin with `=`, `+`, `-` or `@`); the CSV does. Open the CSV in a spreadsheet, not the text.
A very large answer (50,000 entries of the history as CSV) takes about a second and holds the app meanwhile: ask for a period (`--since`) or a limit (`--limit`).
In the CSV of `log query`, `started_from` holds the paths of the programs the entry's program came from, nearest first, one per
line inside the quoted field (`started_from` in JSON is an array); a line break within a path is stored as U+2424.
`alerts list` and `incident list` end each line with the review state (`Open`, `Reviewed`, `Reviewed, recurred` or
`Resolved`; the `state` key in JSON).

When the filter does not run the rules eNGF shows (docs/RULES.md, "When the filter cannot use rules"), `status` ends with a
line `not in force: <why>`, `status --json` has `rulesInForce` and `rulesProblem`, and the answer to a change ends with
`Not in force: <why>`, except in JSON. The change itself is kept, so the exit status stays 0.

| Exit | Meaning |
|---|---|
| 0 | Done. |
| 1 | The app refused the change or it failed, the message is on standard error. |
| 64 | Usage: unknown command or option, wrong number of arguments, a value that is not valid. |
| 66 | The rule, group, profile or other thing named does not exist. |
| 69 | eNGF is not running, or command line access is off. |
| 75 | Not now: nobody answered the question in time, the screen is locked, another question is open or the last one was not answered with yes, the configuration changed meanwhile, `blocklist update` is already running, or too many commands are open at once (16 of one program, 64 together). Nothing was changed, unless the message is "eNGF did not answer in time." or begins with "Only a part of the answer arrived" or "Too many answers waited": then look what was done. |
| 77 | Not allowed: eNGF is locked, Settings does not allow this command, or the user said no, or the change is too large to show in one question. |

An option may be given only once, except the criteria of `log query`; a repeated one is refused with 64.

A name is matched exactly, ignoring case. A rule, group or object can also be given by its identifier or by the first 6 or
more characters of it. A name that matches more than one thing is refused.

## Commands

Access: read (configuration), history (needs the change switch and unlocked content), change (needs the change switch and
unlocked settings).

### Status and protection

| Command | Access |
|---|---|
| `status [--json]` | read |
| `mode show [--json]`, `mode set ask\|allow\|deny` | read, change |
| `lockdown on\|off` | change (on is always allowed) |
| `risky show [--json]`, `risky keep`, `risky revert` | read, change (keep is always allowed), change |
| `pause <duration>` (1m to 24h, such as `30m`, `2h`), `resume` | change |
| `profile list` (name and identifier), `profile show <name>`, `profile use <name or id>` | read, read, change |
| `group list` (name and identifier), `group on <name or id>`, `group off <name or id>` | read, change |
| `block <host or address> --ttl <n>m\|h\|d` | needs only the first switch |

While **Undo risky changes unless kept** is on (the default), a change that could cut this Mac off is put back after the time set
in Settings, by default 60 seconds, also when `engfctl` made it: Silent Deny, blocking outside a VPN, a Deny rule for every
connection added or switched on, a route that blocks. A script that means it runs `engfctl risky keep` a moment after.
`lockdown on` is not put back.

### Rules

| Command | Access |
|---|---|
| `rules list [--group <name>] [--action allow\|deny\|ask\|continue] [--text <text>] [--json]` | read |
| `rules show <rule> [--json]` | read |
| `rules add --file <path or ->` | change |
| `rules edit <rule> [--name] [--notes] [--action] [--priority on\|off] [--enabled on\|off] [--file <path or ->]` (at least one option) | change |
| `rules enable <rule>`, `rules disable <rule>`, `rules delete <rule>` | change |
| `rules move <rule> --group <name>` or `--before <rule>` | change |
| `rules export`, `rules import --file <path or ->` | read, change |

`rules add` takes the short JSON form of the Paste Rules sheet (one object or a list, at most 500 rules, 1 MB) and runs
the same checks. A rule that is not valid refuses the whole file. Rules the groups already hold are skipped. Applications
are named by bundle identifier or by the path of the program. `rules edit --file` takes one such rule and replaces what the
rule matches, keeping its identity, group (unless the file names one), statistics and position. Built-in rules cannot be
edited, moved or deleted. `rules import` merges an export file and never replaces what is there; replacing everything stays
with `restore`, which asks the person at the Mac.

Read top to bottom, `block` puts its rule first. When the same Deny is there already, made or moved by you, it stays where
it is, and `block` fails if its section is off or an Allow stands above it. A time longer than the one left extends a block
eNGF made; beside a shorter one of yours it adds its own. A Deny from `rules add` that names one program, one server and one port goes
above the Allow that lets that connection through, if the program has connected since eNGF started. An Allow of that kind
goes above the blocklist that blocks the connection. In a section of its own, or below a rule that may stop the
connection too, it stays there, and a line after the identifiers says that the list still blocks it (with `--json` `stillBlocked`: `rule`, `list` and, when a rule is in the way, `below`). Any other rule goes where a new rule goes; `explain --host` says what decides then, and `rules move` changes it.

### Rule groups, tags and objects

| Command | Access |
|---|---|
| `group add <name> [--color <color>]`, `group rename <name> <new name>`, `group delete <name>` | change |
| `tag list`, `tag set <application group> [--tags a,b] [--category <text>]` | read, change |
| `appgroup list\|show <name>` | read |
| `appgroup add <name> [--apps a,b]`, `appgroup delete <name>`, `appgroup add-app <name> <application>`, `appgroup remove-app <name> <application>` | change |
| `hostgroup list\|show <name>` | read |
| `hostgroup add <name> [--kind group\|host\|network\|range\|application] [--entries a,b] [--ports p,q]`, `hostgroup set <name> [--entries] [--ports]`, `hostgroup delete <name>` | change |
| `portgroup list\|show <name>`, `portgroup add <name> [--entries ...]`, `portgroup set <name> --entries ...`, `portgroup delete <name>` | read, change |
| `schedule list`, `schedule add <name> [--days mon,tue] [--windows 08:00-17:00,22:00-06:00]`, `schedule set <name> ...`, `schedule delete <name>` | read, change |

Applications named for an application group must have connected before: they are matched against the recorded ones. An
own application is a host group of kind `application` with ports. A group, object or schedule that a rule or profile uses
is not deleted from under it. Deleting a rule group deletes its rules.

### Blocklists, services, detections

| Command | Access |
|---|---|
| `blocklist list`, `blocklist on <name>`, `blocklist off <name>`, `blocklist update [name]` | read, change |
| `service list`, `service block <service>`, `service unblock <service>` | read, change |
| `detection list`, `detection set <kind> [--enabled] [--priority info\|warning\|critical\|default] [--block none\|day\|forever] [--notify] [--webhook] [--capture]` | read, change |

`blocklist update` downloads the subscribed lists now, as the automatic update does.

### Findings, waiting connections, history

| Command | Access |
|---|---|
| `incident list`, `alerts list` (findings), `alerts pending` | history |
| `alerts answer <id> allow\|deny [--for once\|5m\|1h\|24h\|1w\|forever ...] [--scope host\|domain\|any]` | change |
| `log query [--action allow\|deny] [--text t] [--app a] [--host h] [--address ip] [--port n] [--protocol tcp\|udp\|quic\|icmp] [--direction incoming\|outgoing] [--country c] [--interface i] [--reason r] [--since 6h] [--limit n] [--format csv\|json]` | history |
| `log [n]`, `log stream` | history |
| `explain --last-denied [--app <name or bundle id>]`, `explain --last`, `explain <log entry id>`, `explain --host <host> --app <app> [--port n] [--proto tcp\|udp\|quic\|icmp]` (each with `[--json]`) | history |
| `traffic summary [--range m5\|m15\|h1\|h24\|d7\|d30\|m12] [--app <name>] [--json]` | history |
| `ai inventory [--json]` | history |
| `ai models [--range m5\|m15\|h1\|h24\|d7\|d30\|m12] [--json]` | history |

A field given more than once (`--host a --host b`) matches either, as chosen values of one field do in the Logs screen;
different fields all apply. `alerts answer` makes the rule the choice implies and tells the filter, as the alert window
does; the default answer is once, which makes no rule.

`ai models` gives the numbers of the Local Models pane. `nothing seen` is not a zero: no connection was recorded, which
does not mean there was none; with `--json` it is `null`. The amounts of a script are empty when `told-apart` is `no`, as
they cannot be told from those of the program that runs it. Bytes are recorded since `bytes-recorded-since`.
`outgoing-blocked` is `yes` only while the rule holds every outgoing connection of the model itself; `started-programs` says
whether such a rule holds the programs it starts too (`covered`, `not-always-covered`, `not-covered`). When it is `no`,
`not-blocked-because` says what is in the way, such as `group-off`, `not-in-profile`, `not-filtering`,
`another-rule-first` or `still-open`. It is empty when there is no rule but one can be made.

### Explaining a decision

`engfctl explain` answers why a connection was allowed or blocked and what to change. It is for people and for programs
that help them: the JSON keys below are stable, and it only reads. Name the connection one way:

- `--last-denied` is the newest blocked connection in the log (`--app` limits it to one application, by name or bundle
  identifier), `--last` the newest of all, and `<log entry id>` one entry (`log query --json` prints each `id`).
- `--host <host or address> --app <app>` is a what-if: what the rules in force say about a connection that may never have
  happened, as Test a Connection does. `--port` (default 443) and `--proto` (default tcp) refine it. The application must be
  one eNGF has recorded.

It is a history command: it needs the switch that lets `engfctl` change protection and read history, and it answers nothing
while eNGF is locked with the lock hiding content. It works while the settings are locked, because it changes nothing.

| Key | Content |
|---|---|
| `decision` | `allow`, `deny` or `ask`. |
| `source` | What decided it: `rule`, `blocklist`, `lockdown`, `kill_switch`, `vpn_required`, `exit_country`, `call_mode`, `data_limit`, `mode`, `incoming_default`, `local_network_incoming`, `alert_timeout`, `app_closed` (eNGF was not running to ask), `one_time_decision`, `protocol_mismatch`, `byte_pattern`, `weak_tls`, `intrusion_prevention`, `monitoring` (nothing was blocked, the reason says what would have been), `report_only` (a report-only blocklist would have blocked it, the connection was allowed), `paused`, `filter_disabled`, `system_essential`, `unknown` (the log's reason is not one eNGF knows). |
| `reason` | The reason as recorded, or as computed now. |
| `rule` | Null, or `id`, `name`, `sentence` (such as `Deny all → ads.example`), `enabled` and `exists`. When the rule is gone `exists` is false and the sentence is the recorded one. |
| `list` | Null, or `name` and `entry`: the blocklist and the entry that matched. |
| `app`, `bundle_id`, `host`, `address`, `port`, `protocol`, `direction`, `time` | The connection. |
| `origin` | `recorded` (from the log, as it happened) or `computed` (a what-if, decided now). |
| `log_entry_id` | The entry, or null for a what-if. |
| `configuration_changed`, `changed_since` | True and a sentence when the record may not match the rules now: its rule was deleted, changed or turned off, its list entry is gone, or the rules in force would decide differently. False and null when nothing differs. Both null when that is not known: the comparison could not be made, or the application is not one eNGF has recorded, so nothing is replayed. The decision itself is always what was recorded. |
| `today` | Null, or `decision`, `source` and `reason` of the rules in force now for the same connection. |
| `matching_rules` | For a what-if: other rules that match without deciding it (`id`, `name`, `sentence`, `enabled`, `exists`). |
| `suggested_fix` | Plain sentences: one narrow rule or exception, or what to wait for or connect, and why a rule that asks did not when the signature of the program could not be confirmed. Never a suggestion to turn protection off as a whole. |
| `suggested_commands` | Commands that carry out a suggestion, such as `printf '%s\n' '{"action":"allow",...}' | engfctl rules add --file -`. They need the change switch and unlocked settings, and nothing runs them for you. |

Without `--json` it prints `name<TAB>value` lines, with one line per suggestion.

### Settings and DNS

| Command | Access |
|---|---|
| `settings get [key] [--json]`, `dns show [--json]` | read |
| `settings set <key> <value>` | change |

`settings get` lists the allowed keys with their value, whether they can be set, and what they take. Settable: `mode`,
`lockdown`, `notifications`, `dns-protection`, `show-alerts`, `block-when-closed`, `play-alert-sound`, `notify-on-prompts`, `notify-on-threats`,
`auto-update-blocklists`, `review-blocklist-updates`, `auto-lockdown-on-critical`, `resolve-host-names`,
`allow-incoming-from-local-network`, `switch-profiles-automatically`, `volume-baseline`, `spoof-detection`,
`mark-auto-rules-unapproved` (on or off) and `history-retention-days`, `alert-timeout`, `unused-rule-days` (numbers in a
range). Some values ask first, see above. Read only: `dns-upstream` and `webhook-url` (shown as scheme and host), and `threat-intel-key`, `shodan-key`, `openhash-token`,
`censys-token`, `urlscan-key` (shown as `set` or `not set`). Nothing that guards access to eNGF itself (the lock, these
switches, capture access, shortcut permissions) can be set from a program.

### Other

`verify-audit`, `capture app|address|stop`, `backup`, `restore <file>` are as before.

## Left out

Not possible safely from outside the app, so not offered:

- Replacing all rules from a file (`restore` asks the person at the Mac).
- Changing the lock, the command line switches, shortcut or capture permissions.
- Setting or reading API keys, webhook addresses and DNS upstream addresses.
- Creating or editing profiles, byte patterns of own applications, DNS overrides, and rules for a chosen user (the
  interface only).
- Adding a blocklist by address: a download from an address a program names is the user's decision.
- Pausing until restart, and pauses longer than 24 hours.
