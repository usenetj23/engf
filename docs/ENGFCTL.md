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

Every command that changes something goes through the same `AppModel` call as the interface. It refuses while the
settings are locked (except `lockdown on` and `risky keep`, which only tighten), writes `command line ...` to the audit log, and ends
with the error the interface would have shown when the change is invalid. With the lock set to hide content, nothing
that shows rules, groups, profiles, history or findings answers; `status`, `mode show`, `settings get` and `dns show` still do.

Rule changes also appear in the audit log as `rule added`, `rule changed` and `rule removed`, as for any other change.

## Output and exit codes

Every list and show command accepts `--json`: a list is a JSON array of objects, a single item a JSON object, with keys
sorted. Without it a list is tab separated lines without a header, a single item `name<TAB>value` lines. Tabs and line
breaks inside a value are replaced by spaces. `log query` and `alerts list` print CSV unless `--json` or `--format json`.
In the CSV of `log query`, `started_from` holds the paths of the programs the entry's program came from, nearest first, one per
line inside the quoted field (`started_from` in JSON is an array); a line break within a path is stored as U+2424.
`alerts list` and `incident list` end each line with the review state (`Open`, `Reviewed`, `Reviewed, recurred` or
`Resolved`; the `state` key in JSON).

| Exit | Meaning |
|---|---|
| 0 | Done. |
| 1 | The app refused the change or it failed, the message is on standard error. |
| 64 | Usage: unknown command or option, wrong number of arguments, a value that is not valid. |
| 66 | The rule, group, profile or other thing named does not exist. |
| 69 | eNGF is not running, or command line access is off. |
| 77 | Not allowed: eNGF is locked, or Settings does not allow this command. |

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
| `profile list`, `profile show <name>`, `profile use <name>` | read, read, change |
| `group list`, `group on <name>`, `group off <name>` | read, change |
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
above the Allow that lets that connection through, if the program has connected since eNGF started. Any other rule goes where a
new rule goes; `explain --host` says what decides then, and `rules move` changes it.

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

A field given more than once (`--host a --host b`) matches either, as chosen values of one field do in the Logs screen;
different fields all apply. `alerts answer` makes the rule the choice implies and tells the filter, as the alert window
does; the default answer is once, which makes no rule.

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
| `source` | What decided it: `rule`, `blocklist`, `lockdown`, `kill_switch`, `vpn_required`, `exit_country`, `call_mode`, `data_limit`, `mode`, `incoming_default`, `local_network_incoming`, `alert_timeout`, `one_time_decision`, `protocol_mismatch`, `byte_pattern`, `weak_tls`, `intrusion_prevention`, `monitoring` (nothing was blocked, the reason says what would have been), `report_only` (a report-only blocklist would have blocked it, the connection was allowed), `paused`, `filter_disabled`, `system_essential`, `unknown` (the log's reason is not one eNGF knows). |
| `reason` | The reason as recorded, or as computed now. |
| `rule` | Null, or `id`, `name`, `sentence` (such as `Deny all → ads.example`), `enabled` and `exists`. When the rule is gone `exists` is false and the sentence is the recorded one. |
| `list` | Null, or `name` and `entry`: the blocklist and the entry that matched. |
| `app`, `bundle_id`, `host`, `address`, `port`, `protocol`, `direction`, `time` | The connection. |
| `origin` | `recorded` (from the log, as it happened) or `computed` (a what-if, decided now). |
| `log_entry_id` | The entry, or null for a what-if. |
| `configuration_changed`, `changed_since` | True and a sentence when the record may not match the rules now: its rule was deleted, changed or turned off, its list entry is gone, or the rules in force would decide differently. The decision itself is always what was recorded. Null when nothing differs, or when the application is not one eNGF has recorded (nothing is replayed then). |
| `today` | Null, or `decision`, `source` and `reason` of the rules in force now for the same connection. |
| `matching_rules` | For a what-if: other rules that match without deciding it (`id`, `name`, `sentence`, `enabled`, `exists`). |
| `suggested_fix` | Plain sentences: one narrow rule or exception, or what to wait for or connect. Never a suggestion to turn protection off as a whole. |
| `suggested_commands` | Commands that carry out a suggestion, such as an `echo '{"action":"allow",...}' | engfctl rules add --file -`. They need the change switch and unlocked settings, and nothing runs them for you. |

Without `--json` it prints `name<TAB>value` lines, with one line per suggestion.

### Settings and DNS

| Command | Access |
|---|---|
| `settings get [key] [--json]`, `dns show [--json]` | read |
| `settings set <key> <value>` | change |

`settings get` lists the allowed keys with their value, whether they can be set, and what they take. Settable: `mode`,
`lockdown`, `notifications`, `dns-protection`, `show-alerts`, `play-alert-sound`, `notify-on-prompts`, `notify-on-threats`,
`auto-update-blocklists`, `review-blocklist-updates`, `auto-lockdown-on-critical`, `resolve-host-names`,
`allow-incoming-from-local-network`, `switch-profiles-automatically`, `volume-baseline`, `spoof-detection`,
`mark-auto-rules-unapproved` (on or off) and `history-retention-days`, `alert-timeout`, `unused-rule-days` (numbers in a
range). Read only: `dns-upstream` and `webhook-url` (shown as scheme and host), and `threat-intel-key`, `shodan-key`,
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
