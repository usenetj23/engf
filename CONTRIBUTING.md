# Contributing to eNGF

## Build and run

Open `App/eNGF.xcodeproj` in Xcode and run the **eNGF App** scheme.

Signing is Automatic, and the team and bundle identifiers come from `App/eNGF.xcconfig`. No team is set there, so to sign create `App/Local.xcconfig` (git ignores it):

```
DEVELOPMENT_TEAM = ABCDE12345
ENGF_BUNDLE_PREFIX = com.example.engf
```

Use a prefix you can register. The app becomes `<prefix>.app` and the filter extension `<prefix>.app.filter`; the code reads both from Info.plist, so nothing else needs editing. Your team needs the Network Extension (content filter) and System Extension capabilities.

Packet Capture Access uses an Endpoint Security system extension (`<prefix>.app.endpoint`), whose entitlement Apple grants per team on request. It is off by default (`ENGF_ENDPOINT = NO` in `App/eNGF.xcconfig`): the extension is still built and embedded, signed without that entitlement, and the app does not offer the feature. If your team has the entitlement and a provisioning profile that carries it, add `ENGF_ENDPOINT = YES` to `App/Local.xcconfig`.

The software updater (Sparkle, fetched by Xcode as a Swift package) stays off while `App/eNGF.xcconfig` names no feed.

Part of the core is written in Rust (`rust/`). Install Rust with `brew install rust` and run `scripts/build-rust` once before the first build, also before building in Xcode, and after every change in `rust/`.

`swift build` and `swift test` build and test the package targets without Xcode. Zero compiler warnings is the bar.

### Running with the filter

macOS only loads system extensions from `/Applications`. Copy the built `eNGF.app` there (Product > Show Build Folder in Finder) and open it. macOS then asks you to allow the extension in System Settings > General > Login Items & Extensions > Network Extensions, and to add the content filter. After both approvals the status reads "Filter active" and rules are enforced, also while the app is closed.

Without the extension, eNGF observes connections through the system's `nettop` tool. It cannot block in that mode, and it sees addresses instead of host names (reverse DNS lookup is an opt-in setting).

## Layout

| Path | What |
|---|---|
| `App/eNGF.xcodeproj` | The Xcode project: builds and signs the app and embeds the extensions |
| `App/eNGF.xcconfig` | Signing team and bundle identifier prefix; override in `App/Local.xcconfig` |
| `rust/` | The core in Rust, without third-party crates: rules, blocklists, findings, parsers, the saved setup |
| `Sources/ENGFCore` | Models, SQLite store, offline world map, shared backend code and the Swift side of the Rust core |
| `Sources/ENGFUI` | SwiftUI app model, screens, menu bar panel, connection alert, rule editor |
| `Sources/eNGF` | App entry point, composition, Network Extension backend with failover |
| `Sources/engfctl` | The command line tool and the MCP server |
| `Extension/ENGFFilter` | Network system extension: content filter (`NEFilterDataProvider`), DNS proxy and transparent proxy |
| `Extension/ENGFEndpoint` | Endpoint Security system extension |
| `Extension/ENGFWidgets` | Widgets |
| `Resources/` | App icon, DB-IP Country Lite and ASN Lite (CC BY 4.0), Natural Earth 110m and 50m country outlines (public domain), Public Suffix List (MPL 2.0, unmodified), known trackers derived from Exodus Privacy (ODbL 1.0), hardware vendors (IEEE), country flags (MIT), the Mac Benchmark catalogue. See [NOTICE.md](NOTICE.md) |
| `Tests/` | Unit and integration tests |
| `docs/` | Rule precedence, `engfctl`, the MCP server, managed settings, privacy, cryptography and more |

## Behavior worth knowing

- Rule precedence is deterministic and documented in [docs/RULES.md](docs/RULES.md).
- In Alert mode a connection no rule decides is held until you answer. Unanswered alerts are denied after two minutes. If the app is not running to ask, such connections are allowed, unless **Block unknown connections while eNGF is closed** is on.
- The status never says "Filter active" unless the extension is installed, enabled and connected.
- Locations come from the bundled country level database. Settings (or the prompt on the Map) downloads DB-IP City Lite into `~/Library/Application Support/eNGF/GeoIP/`; any other city level `.mmdb` (GeoLite2 City) placed there works too. The GeoIP tests that need a city database run when `ENGF_CITY_DB_GZ` points to a downloaded `dbip-city-lite-YYYY-MM.mmdb.gz`.
- There is no sample or demo data anywhere. With nothing recorded, every screen shows its empty state.

## Pull requests

- Keep changes focused, and add or update tests for behavior changes.
- `swift build` must finish with no warnings, and `swift test` must pass.
- `swiftlint lint --strict` must print nothing. After changes in `rust/`, `cargo test` and `cargo clippy` there must pass too.
- New text in the interface needs a translation in all six languages: `scripts/translate-strings` exports what is missing and imports it, and `scripts/build-strings --check` must pass.
- User visible text never uses an em dash, an en dash, a middle dot or a bullet.

By contributing, you agree that your contributions are licensed under the [AGPL-3.0-or-later](LICENSE).
`REUSE.toml` records the copyright and licence of every file, so a new file needs no header of its own. Code or data
copied from elsewhere keeps its own notice and gets its own entry there.
