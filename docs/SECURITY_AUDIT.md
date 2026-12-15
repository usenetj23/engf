# Security audit and finding calibration

The Security Audit card (Alerts) gives a score from 0 to 100 made of two parts. Code: `ENGFCore/Alerts/SecurityAuditEngine.swift` (findings), `AuditPosture.swift` (posture), `SecurityAudit.swift` (types). Both engines are pure: `AppModel.auditPosture(now:)` builds the `AuditPosture` value from what the model knows. Every line of the card shows its points and a tooltip with its rule.

```
score = clamp(0, 100, posture + findings)        posture 0...85, findings -40...+15
```

## Posture: what protects (0 to 85)

Without an enforcing filter only the first line can score, and it scores 0. Enforcing means `FilterStatus == .active`, not in monitoring (IDS) mode, not paused.

| Line | Points | Rule |
|---|---|---|
| Filter | 30 | 30 when enforcing, else 0 |
| Connections without a rule | 15 | Silent Deny or Lockdown 15, Alert 12, Silent Allow 0 |
| Incoming connections | 10 | 10 when the incoming default is Deny or Lockdown is on |
| Blocklists | 8 | 1 or 2 enabled lists 5, 3 or more 8 |
| Settings lock | 3 | 3 when changing settings needs authentication |
| Rules allowing any server | 14 | `round(14 * exp(-exposure / 20))` |
| Unanswered alerts | 5 | none 5, 1 to 3 give 3, 4 to 9 give 1, 10 or more 0 |

Exposure is the sum over every enabled, non-expired Allow rule whose server is "any server" (blocklist exceptions excluded):

- port: any port 3, a port other than 80 and 443 (or a range) 1.5, 80 or 443 0.5
- one application or macOS daemon on 80 or 443 is not counted: a browser, a signed app such as OneDrive or `trustd` doing HTTP or HTTPS is ordinary web traffic of the program the rule names (`AuditPostureEngine.isOrdinaryWebClient`)
- still counted on 80 or 443, at 0.5: a command-line tool any script can drive (a path without a bundle ID under `/bin/`, `/usr/bin/`, `/usr/local/`, `/opt/`, `/Library/Frameworks/` or `/Users/`, such as curl, python or nc), and a shared system helper, which every app with a web view or a background download uses
- times 3 when the program is "any program"
- times 2 for macOS background services, a developer, a group or a tag, or, on other ports, a shared system helper (`com.apple.WebKit.Networking`, `com.apple.WebKit.WebContent`, `com.apple.WebKit.GPU`, `com.apple.nsurlsessiond` or `/usr/libexec/nsurlsessiond`, `com.apple.cloudd`, `com.apple.CFNetwork.AuthBrokerAgent`)

The card lists these rules, heaviest first, each with "Show rule" (opens it in Rules).

## Findings: what happened (-40 to +15)

Each finding weighs `severity weight * kind factor`:

- severity: critical 8, warning 3, info 0 (info weighs nothing)
- kind factor: 1.5 for strong evidence (kill chain, command in DNS, canary tampered, honeyport probe, ARP spoof, Wi-Fi twin, IDS match, protocol mismatch, self integrity, MCP server, dual-use tool, credential flood, exfiltration burst, threat intel, DNS tunnel), 0.5 for statistical or context kinds that are often benign (ML anomaly, generated domain, beaconing, upload spike, watchlist country, new host, cleartext, volume deviation, flow drift, DNS lookup volume, connection burst and rate, data use, AI spike, shadow AI, unattended egress, direct DNS, DNS over HTTPS by an app, port scan, scan from this Mac), 1 for the rest

The weight is then split by the share of the connections behind the finding (matched by host, or by program for program findings) that were denied: the denied share counts as a **plus** (protection proven), the rest as a **minus**. A finding without a matching connection counts as allowed. A repeated-block finding is denied by definition, so it is always a plus.

Bounds: a kind loses at most 15 points and adds at most 15, minus overall is capped at 40, plus overall at 15. The card shows each kind's own points (after its own caps) and the total line as `plus 50.7 (counts 15), minus 77.8 (counts 40)`: the sums over the kinds first, then what counts after the overall caps; its tooltip explains both caps. A plus of 15 cannot make up for a weak posture (a posture of 49 reaches 64) and a strong posture keeps at least 45 under the worst findings. High-risk countries (a watchlist country, allowed, not a CDN cache host) take 0.5 per host, at most 5, inside the same minus.

eNGF's own traffic (bundle identifier of the app or its extensions, signed with Developer ID by the team that signed the running eNGF) is left out of findings, risky countries and the audit. A copied identifier without that signature is not.

### Measured case, as a fixture (`AuditEngineTests.measuredFixture`)

A Mac with an active filter, mode Alert, incoming Deny, 6 blocklists and the alert set of the 24 hour measurement (505 ML anomalies, 80 generated domains, 10 critical and 18 warning threat hits, 16 repeated blocks, 7 watchlist hits): old formula 13. New formula with the same alerts: posture 65, findings -25, score 40. With the calibrated detectors below (ML info, shared-address verdicts info, cloud names not flagged, CDN cache hosts info): posture 65, findings +15 from the 16 blocked retry findings and the blocked threat verdicts, score 80.

## Calibration of the detectors

**Threat intel** (`SecurityAlertEngine.threatSeverity`). A bad verdict on a shared address reached by a known host name is `info` ("shared address, reports likely concern another site"). Shared means: the verdict's usage type (AbuseIPDB `usageType`, matched in normalised text, so ISP names with commas do not matter) says Content Delivery Network (Data Center/Web Hosting/Transit alone does not count: a command server on a rented server is hosting too); or the address is in a curated shared range (`SharedInfrastructure.sharedRanges`: GitHub Pages, Fastly, Cloudflare, the Google Cloud load balancer range, CloudFront, Akamai); or the name is under a cloud edge suffix. Without a host name nothing says which site was meant, so only an address in a curated shared range (not the usage type alone) is graded info. A `suspicious` verdict with confidence below 50 (`threatWeakConfidence`) is `info` ("weak verdict"): AbuseIPDB reports 39 to 48 percent on CDN addresses again and again. Critical needs a malicious verdict with confidence of at least 75 on an address that is not shared; everything else is a warning. Trade-off: a command server on a rented VPS that connects by name is graded info too; the verdict remains visible in the finding text and in Threat Intelligence.

**ML anomaly** (`FlowOutlierDetector`). The isolation forest scores a flow 0 to 1; a fixed low threshold flags every long-tailed population (1 flow in 7 measured). Now:
1. Scale: `FlowFeatures` already works in `log1p`. Standardising on top changes nothing for a forest (split thresholds are uniform between the minimum and maximum of a feature, so affine scaling gives the same trees); the robust median/MAD deviation is used as an independent second gate instead.
2. Gate: forest score at least 0.65 (0.60 for flows to a watchlist country) and a robust deviation of at least 3.5 sigma on some feature; or, for a flow extreme on one volume feature (at least 8 sigma on bytes, counts, interval, span or bytes per connection), a score of at least 0.60. The deviation alone no longer raises anything.
3. Contamination: at most 1 percent of the window, between 1 and 5 flows, highest score first.
4. At least 40 flows (`mlMinFlows`). Fixed seed: the same window always gives the same flows.
5. Allow rules do not exempt a flow: a rule says the connection may happen, not that the program behaves as it always has, and a compromised program on an allowed server is the case worth finding. Blocked flows carry no behaviour and stay out of the population.
6. Severity is info, warning when another finding of warning or more is on the same host.

The test (`FlowOutlierTests`) builds 320 log-normal flows plus two clear outliers for five seeds: both are flagged and false positives stay at or below 1 percent.

**Generated domains** (`DGADetector`). Names under a cloud or CDN suffix (`SharedInfrastructure.cloudEdgeSuffixes`: blob.core.windows.net, sharepoint.com, googlevideo.com, cloudfront.net, akamaiedge.net, fastly.net, azureedge.net, amazonaws.com, 1e100.net and others) are skipped, which covers hex and numeric shard labels there. The same labels under any other suffix still score.

**High-risk countries.** Cloud edge hosts (googlevideo.com caches that GeoIP places in RU) give a watchlist finding of severity info and are left out of the audit's list; eNGF's own tool traffic is excluded everywhere.

**Generated domains, revised** (`DGADetector`). A DGA generates the name it registers, so only the **registrable label** is judged (`DomainName.baseDomain`, which uses the Public Suffix List when installed: `apple` in `api-spotlight-aeun1b.smoot.apple.com`). Subdomains belong to the domain's owner and are not scored; "deeply nested" is no longer a reason. The label is split on hyphens and digits before the vowel and consonant-run tests (`y` counts as a vowel). It flags only when all of these hold: at least 10 characters, entropy at least 3.0 bits/char, and not pronounceable (letters with fewer than 20 percent vowels, or a consonant run of 6 with fewer than 30 percent vowels, or more than 20 percent digits interleaved with letters). Still flagged: `xjw3k9qpzt7v.com`, `qmzkrtvbxlwp.net`, `a8f3kd92mxq0z.info`, also under any subdomain. A host directly under a shared suffix is its own registrable name, which is why `r2.dev` and `c.youtube.com` joined the cloud edge suffixes (bucket ids and cache nodes are provider generated). Trade-off: a random subdomain under an ordinary domain, or a DGA that joins dictionary words, is not seen here.

**Repeated Block** (`AlertCalibration.isBlockedOnlyAsSharedAddress`). A destination retried after being denied is `info` when every denied connection had a host name and was denied only by a blocklist entry for its address (an IP or a range), and that address is a shared CDN one (`SharedInfrastructure.sharedRanges`). Such an entry blocks every site behind the address; a browser's update server on GitHub Pages retries because it is legitimate. The finding text names the cause. Every other retried block stays a warning.

**Beaconing** (`AlertCalibration`, `SecurityAlertEngine.beaconExplanation`). Regular polling is `info` when: the destination is on the built-in infrastructure list or the curated service list (package registries npm, PyPI, crates, RubyGems, Go, Docker, Maven; Slack; Microsoft update CDN `onecdn.static.microsoft`; Apple; Google APIs); or a known AI agent (`AIWatch.knownAIClients`) talks to a provider of `AIWatch.registry`; or an enabled Allow rule that names the program (an application, developer or group, not "any program") and the host or domain (not "any server") decided the connection (`Verdict.Source.rule`). Everything else keeps its warning, for example `Zen` to `forums-tags.cisco.com` until the user allows it by a rule. The rule check needs the rules, so `SecurityAlertEngine.evaluate` takes `rules:`. The finding text says why it is info.

**Upload spike** (`AlertCalibration.expectedUpload`) is `info` for: a known AI agent to its own provider (`AI Upload Spike` watches that volume); an Apple-signed `networkQuality`, `nsurlsessiond`, `cloudd` and similar to Apple names; Apple-signed `notarytool` to `notary-submissions*`; Apple-signed `dataaccessd` to any named account server; a sync client with a verified signature (OneDrive, Dropbox, Google Drive, Box) to its own service names. The **kernel** row (`macOS kernel`, no program behind the flow, for example the L2TP part of a VPN or kernel level sync) is `info`: there is nothing to block or ask, and a program name cannot be faked into it, the exfiltration burst detector still reads the volume. Signature checks use what the filter verified: a lookalike name without Apple's or a developer's signature stays a warning, as does any other program or destination.

**Watchlist country.** Cloud edge names now include `c.youtube.com` (YouTube cache nodes) next to googlevideo.com. eNGF's own traffic is left out by bundle identifier and, for a program named eNGF or run from an eNGF.app folder (a development build with another identifier) and signed by the same team, also when the destination is an address of the DNS Benchmark's resolver list (`DNSBenchmarkResolvers.all`; the Yandex entry 77.88.8.8 is what `dns.yandex.com` resolves to). Another process contacting the same resolver still raises the finding. Which of the two the measured `dns.yandex.com` was cannot be told from the history alone.

**Unchanged on purpose.** DNS over HTTPS by an App (7) and Connection Burst (4) stay as they are: the first is a real way around DNS filtering, the second a real behaviour worth a look.

**Fixture.** `CalibrationFixtureTests.realMacCalibration` feeds the measured names, programs and byte counts through the engine. Warning or worse findings of the benign flows before: Generated Domain 19, Upload Spike 7, Beaconing 5, Watchlist Country 2, Threat Intel 1; after: none. Each class has a test that a real bad case is still raised.
