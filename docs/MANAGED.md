# Managed settings

An organization can set part of eNGF through a configuration profile, from an MDM server or installed by hand. The
settings sit in the managed preferences of eNGF's domain, the app's bundle identifier (`io.github.usenetj23.engf.app` in
the published build). The payload type of the profile is that domain.

## Keys

Every key is optional. One entry eNGF cannot read refuses the whole payload: half of an administrator's rules could let
through what the other half was meant to stop. Keys that start with `Payload` are the profile's own and are skipped.

| Key | Type | Meaning |
|-----|------|---------|
| `Mode` | string | `alert`, `silentAllow` or `silentDeny`; replaces the user's mode and the profile's |
| `Rules` | array of dictionaries | rules above the user's, at most 500 (below) |
| `LockSettings` | boolean | the settings lock is on, and only an administrator lifts it |
| `DisableUninstall` | boolean | Uninstall in the app is not offered |

A rule has these fields; only `action` is required, and any other field refuses the payload.

| Field | Values |
|-------|--------|
| `action` | `allow` or `deny` |
| `app` | a full path, or a bundle identifier; left out for every program |
| `team` | the team identifier a bundle identifier's signature must carry; without one, a bundle identifier matches only Apple's own software |
| `domain`, `host`, `address` | at most one: a domain and its subdomains, one host name, or an address or network such as `10.0.0.0/8` |
| `port` | `443` or `"8000-8080"` |
| `protocol` | `tcp`, `udp`, `icmp` or `any` (default); a port needs `tcp`, `udp` or `any` |
| `direction` | `outgoing` (default), `incoming` or `both` |
| `name` | text of at most 200 letters, shown for the rule |

A managed Allow can still lose to what the user turns on to block more (call mode, a data limit, the VPN kill switch, a
failed VPN or exit country condition, Lockdown, inspection, Tripwire, the question asked again after a signature
changed): the user can only tighten. A managed Deny also blocks eNGF's own connections it covers (the update feed, the
OpenHash lookup). `Mode` `alert` asks the user about what no rule decides, so it enforces nothing beyond the rules; use
`silentDeny` to block it.

Managed rules rank above every rule of the user (`docs/RULES.md`, section 2). The library checks the payload
(`rust/src/managed.rs`) and the filter lays it over the user's configuration (`ManagedSettings.applying`).

## Where the filter reads them, and why

The filter extension reads the file macOS keeps for a profile installed for the whole Mac,
`/Library/Managed Preferences/<app id>.plist`, itself (`ManagedPreferences.read`), at start and whenever the file changes
(it looks every 5 seconds). The app never sends managed settings to the filter. This is the path a user process cannot
forge: macOS writes the file as root into a folder only root can write, and the filter takes it only when the file and the
folder are owned by root, are not links and are writable by no group and no one else. Preferences of a profile installed
for one user, or written with `defaults`, are not managed settings for eNGF: a user can install the first without an
administrator and write the second at will, so neither is read. A profile installed by hand must therefore be one for the
whole Mac (`PayloadScope` `System`, which eNGF's export writes); macOS asks for an administrator to install it.

- The file is opened without following a link and checked and read through that one descriptor, at most 1 MB, and its
  values are counted (at most 8 levels deep, 20,000 values, 1 MB of text) before they are converted, each as often as the
  file refers to it.
- One entry that cannot be read refuses the whole file. The filter then keeps the last valid managed settings in force
  (also across a restart, from the checked payload kept in its own folder, `managed.json`, which is checked again when
  read), and tells the app why, which shows the reason. It reads a refused file again every minute, though it did not
  change: what refused it may have been a fault of a moment.
- Removing the profile removes the file, and the filter releases everything once the file has been missing on every look
  for 15 seconds: managed rules, the mode and the lock. A file missing for a moment, while a profile is replaced or at a
  start, releases nothing, and the saved copy stays until the absence is confirmed.
- With no saved configuration in force at start (none, unreadable, its key not available yet, or refused), the managed
  rules apply alone until the app sends one. Removing the saved state for an uninstall keeps `managed.json` while the
  managed settings are in force (with the filter not running, whenever it is there), and a profile read after that is
  still copied.
- While the managed settings set a mode or hold a rule, the filter filters whatever the app's switch says, and ignores a
  pause and monitor only.

Limits. The filter cannot keep itself installed: an administrator can remove the content filter in System Settings or
delete eNGF, and a tampered app can still turn the content filter configuration off. An organization that must prevent
that deploys the content filter and the system extension through MDM as well (the Web Content Filter payload names
eNGF's filter, and the System Extensions payload can mark it as not removable); a profile installed by hand cannot do that.
The filter enforces the mode and the rules; the settings lock and Disable Uninstall are kept by the app, so a tampered app
can ignore them, but not the rules.

The settings lock is lifted with the authorization right `<filter id>.unlock-managed`, which the filter defines at start:
an administrator's name and password every time, not shared and not remembered. The app checks the right's definition
(`AuthorizationRightGet`) before it asks, and unlocks nothing while the right is not defined yet or no longer asks for
that, for example after it was changed to allow everyone; the system's default rule, which shares a recent
administrator's credentials, is never used for it.

## In the app

Settings, Privacy & Data, Managed Settings shows the mode, the number of managed rules, the lock and Uninstall as the profile sets
them, and why a profile was refused. Controls a profile decides are disabled, with "Managed by your organization" above
them: the mode, and while the managed settings enforce anything, the filter switch and Pause (monitor only is refused
too). A change to them from the menu bar, a shortcut or `engfctl` is refused the same way.

With managed settings present, or a refused profile, the settings lock asks for an administrator's name and password
every time (`ManagedPreferences.unlockRight`, above). On a Mac where the user is an administrator, that is the user's own password: managed Macs use standard
accounts. The app reads the same file as the filter, every 5 seconds, and a refused one again every minute. At a start with a refused file it shows the reason and asks the filter
for the last valid settings, which the filter keeps: they hold in the app too. Should the filter have none, or not answer, the
settings lock stays on until the file is read well or is gone for 15 seconds. What such a file was meant to say is then not
known to the app: Disable Uninstall does not hold, so an administrator who lifts the lock can uninstall eNGF, and the mode
shown and in force is the user's own.

### Out of a refused file

A refused file never frees anything, so putting it right is the way out:

1. Settings, Privacy & Data, Managed Settings names what was refused, such as `rule 3: port must be ...`.
2. Correct the profile and install it again, from the MDM server or by hand. eNGF reads the new file within 5 seconds.
3. Or remove the profile, in the MDM server or in System Settings, General, Device Management. Settings in force,
   and the lock of a Mac on which no valid settings are known, end once the file has been gone for 15 seconds; another
   refused profile put in its place meanwhile keeps the lock.

Until then an administrator lifts the settings lock with name and password, if the filter runs: it defines the right for that.

**Export…** writes a profile for the whole Mac (`PayloadScope` `System`, payload `com.apple.ManagedClient.preferences`) from
a chosen mode, the lock, Disable Uninstall and the enabled rules of chosen groups. Only rules a profile can carry go in:
Allow or Deny, forever, for every program, a path (not pinned to one build) or a bundle identifier with its team, a host,
domain or address, one port or a range, a protocol and a direction. The rest are counted as left out, also a rule for another
Mac and one with a field this version does not know. The file is checked
as the filter will read it before it is written.
