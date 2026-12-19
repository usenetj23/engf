# Mac Benchmark

The Mac Benchmark (Alerts, Mac Benchmark) checks this Mac against every recommendation of the CIS Apple macOS
Benchmark for the macOS it runs, levels 1 and 2, and gives a score per level. It is separate from the Security Audit:
the audit's score (docs/SECURITY_AUDIT.md) does not change with it, and This Mac in the audit keeps its own weighting
and links here. eNGF only reads settings; it never changes one and only opens System Settings on request.

eNGF is not affiliated with or endorsed by the Center for Internet Security, and the Mac Benchmark is not a CIS
certification of any kind. No text of the CIS documents is reproduced: the app shows each recommendation's number,
level and a title of our own. Descriptions are adapted from the NIST macOS Security Compliance Project (CC BY 4.0) or
written by us (NOTICE.md).

## Sources

| macOS | Benchmark | Recommendations | Read automatically | Checked by hand |
|---|---|---|---|---|
| 15 | CIS Apple macOS 15.0 Sequoia Benchmark 3.0.0 | 130 (level 1: 92, level 2: 38) | 94 | 36 |
| 26 | CIS Apple macOS 26 Tahoe Benchmark 2.0.0 | 129 (level 1: 92, level 2: 37) | 94 | 35 |
| 27 | CIS Apple macOS 27 Golden Gate Benchmark 1.0.0 | 127 (level 1: 91, level 2: 36) | 93 | 34 |

A newer macOS uses the newest benchmark below it until the catalogue is updated.

The mapping from recommendation to setting comes from the NIST macOS Security Compliance Project (mSCP),
`https://github.com/usnistgov/macos_security`, pinned at commit `6be8866557dfd3b68c70cbf6b8b02dcf8c9a800d`
(main, 2026-12-17). Its rules carry `references.cis.benchmark` for macOS 15, 26 and 27, and those match the benchmark
versions above exactly (ids, levels, automated or manual). The `sequoia` and `tahoe` branches cite older benchmark
versions (their ids and levels differ from the current documents), and there is no branch for macOS 27, so all three
come from the pinned main commit. Nothing is carried over from one macOS to another.

mSCP is used at development time only. `scripts/build-mac-benchmark.py` reads the pinned checkout and
`scripts/mac-benchmark/checks.yaml` (our titles, recommended states, reasons, how to change each one, the System Settings
pane and the probes) and writes `Resources/MacBenchmark/mac-benchmark.json`, which the app bundles:

```bash
git clone https://github.com/usnistgov/macos_security /tmp/mscp && git -C /tmp/mscp checkout 6be8866557dfd3b68c70cbf6b8b02dcf8c9a800d
uv run --with pyyaml python3 scripts/build-mac-benchmark.py --mscp /tmp/mscp [--verify-cis <folder of pdftotext output>]
```

The script fails when a rule the benchmark cites has no check, when a recommendation appears twice, or when a probe
names an unknown command or reader. `--verify-cis` compares numbers, levels and automated or manual against text
extracted from the PDFs, which stay outside the repository, and fails when a text of the catalogue shares a run of eight
words with a document (some mSCP discussions read the same as the CIS text; those checks have descriptions of our own). `MacBenchmarkCatalogTests` checks the counts above.

## How a recommendation is read

mSCP's check scripts are not run. Each check in the catalogue has typed probes (`MacBenchmarkProbe`), evaluated by
`MacBenchmarkRunner` (`ENGFCore/Security`):

- `preference`: one key of one domain through CFPreferences, for the user, the user on this host, all users, or
  `managed` (only a value a configuration profile forces counts).
- `plist`: one key of a property list file the user can read.
- `launchd`: a service in launchd's list of disabled services.
- `files`: a path present or absent.
- `command`: one of a fixed list of tools with fixed arguments (`MacBenchmarkCommand`).
- `reader`: a named reader in Swift (`MacBenchmarkReaders`) for what needs more: the password policy (`pwpolicy`),
  power settings (`pmset -g custom`), volumes (`diskutil ... -plist`), authorization rights
  (`security authorizationdb read`), audit files (`stat`), home folders, the install log's retention and others.
- `admin`: needs administrator rights; not run.
- `anyOf`, `allOf`: combinations.

Rules for every command: an absolute path and arguments from the app's own code, never from the catalogue, the network
or user input; no shell; 5 seconds each; never as root; nothing that writes. Each command runs at most once per run,
four checks run at a time. The filter extension never runs them. Inside the app bundle the catalogue is read only from
the bundle's own, signed resources, never from a folder beside the app. A run takes about 0.3 seconds on an M-series Mac
with macOS 27.

## States and score

| State | Meaning | In the score |
|---|---|---|
| Passed | The recommended state was read | passed |
| Failed | Another state was read, or nothing sets what must be set | checked |
| Needs administrator rights | Readable only as root (audit settings, sudo, system folder permissions) | beside it |
| Not readable | The source is missing, unreadable or in an unknown format, or a tool gave no answer in time | beside it |
| Not applicable | Not for this hardware (Intel or Apple silicon only) | no |
| Check by hand | A manual recommendation of the benchmark | no |

```
score(level) = floor(100 * passed / (passed + failed))     level 1: level 1 checks only; level 1 and 2: all
```

What could not be read is counted beside the score and never as passed or failed; with nothing checked there is no
score. A run is made when the tab is first opened and on Check Again, never on a timer; it is not stored.

## Known limits

- Safari's own settings live in its sandbox container: only values a profile sets can be read, otherwise Not readable.
- Restrictions that only a profile can set (Apple Intelligence features, external storage, managed settings) read as
  Failed without a profile, as the benchmark expects them set by one.
- Audit flags and retention, sudo settings and the permissions of system folders need root and read as Needs
  administrator rights.
- The score is only as current as the last run, and a setting changed since then shows after Check Again.

## In the PDF report

Reports carry the last run, if there was one this session: the benchmark, when it ran, the score per level with what
could not be read, and the failed recommendations by number. A report never runs the benchmark itself.
