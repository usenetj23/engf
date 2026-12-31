# Notice

eNGF is based on [Egron](https://github.com/Azzurriii/egron), created by Azzurriii and its contributors. eNGF is a
separate project: the Egron project does not publish, endorse or support it.

The code is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE) (AGPL-3.0-or-later), as
Egron is. Copyright in each
part stays with its authors; the history of who wrote what is in the Egron repository.

eNGF started from Egron 1.6.0 in December 2026 and has been modified since.

## Code from other projects

- [Egron](https://github.com/Azzurriii/egron) (AGPL-3.0-or-later): the app eNGF started from, and later changes taken
  over from it. The separate inspector split on macOS 27.0 follows Egron 1.7.7, whose author reproduced the crash.
- [Wiretap](https://github.com/aixisstudio/Wiretap) (AGPL-3.0-or-later): detectors rewritten in Swift and Rust from its
  Python code. Among them are application traffic baselines, presence patterns, generated domain names, the anomaly score,
  attack stages, custom and Sigma rules, AI tool watching, suspicious processes, TLS fingerprints, traffic
  classification and local network devices. `REUSE.toml` lists the files. The table of C2 fingerprints is CC0.
  Wiretap is itself derived from [PCYBOX Orbis](https://github.com/Mister-iks/pcybox-orbis) by Ibrahima Khalilou Lahi
  Samb (AGPL-3.0).
- [Sparkle](https://github.com/sparkle-project/Sparkle) (MIT, with parts under other licences named in its
  [licence file](https://github.com/sparkle-project/Sparkle/blob/2.x/LICENSE)): the software updater, shipped inside the app.

## Bundled data

- Hardware vendors (`Resources/OUI`): the public registry of the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/).
- IP geolocation and networks (Country Lite and ASN Lite) by [DB-IP](https://db-ip.com) (CC BY 4.0)
- Optional list presets: [CERT Polska](https://cert.pl) domains, [HaGeZi](https://github.com/hagezi/dns-blocklists) (GPL-3.0), [Steven Black hosts](https://github.com/StevenBlack/hosts) (MIT), [Peter Lowe](https://pgl.yoyo.org/adservers/), [KADhosts](https://github.com/FiltersHeroes/KADhosts), [Tor Project](https://check.torproject.org) exit nodes, [Feodo Tracker](https://feodotracker.abuse.ch) (CC0), [OISD](https://oisd.nl), [Phishing Army](https://phishing.army), [OpenPhish](https://openphish.com), [TweetFeed](https://github.com/0xDanielLopez/TweetFeed), [NetAPI](https://netapi.com), [AbuseIPDB lists by borestad](https://github.com/borestad/blocklist-abuseipdb), [Blocklist.de](https://www.blocklist.de), [CINS Army](https://cinsscore.com), [BlocklistProject](https://github.com/blocklistproject/Lists), [malicious-domains](https://github.com/romainmarcoux/malicious-domains). None is part of the app: eNGF downloads a list when you add it, under its owner's terms.
- Map outlines from [Natural Earth](https://www.naturalearthdata.com) 1:110m and 1:50m (public domain)
- The look of the globe was inspired by [Orbite](https://github.com/MatisMLDR/Orbite)
- [Public Suffix List](https://publicsuffix.org) (MPL 2.0, unmodified)
- Country flags from [flag-icons](https://github.com/lipis/flag-icons) 7.2.3 (MIT), drawn to PNG by `scripts/render-flags.swift`
- Known trackers derived from the [Exodus Privacy](https://reports.exodus-privacy.eu.org/en/trackers/) tracker database (ODbL 1.0) by `scripts/build-trackers` (Rust)

## Data from online services

Looked up or downloaded only when you ask or switch it on, and kept under the owner's terms:

- Port statistics: [SANS Internet Storm Center](https://isc.sans.edu), [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). The
  Center allows using it to protect your own network, a company's too, but not reselling it ([terms](https://isc.sans.edu/api/)).
- [Shodan InternetDB](https://internetdb.shodan.io): free for non-commercial use; using it to make money needs an enterprise
  licence from Shodan.
- Known flaws of Python, Node.js, OpenSSL and curl: the [Bitnami Vulnerability Database](https://github.com/bitnami/vulndb),
  [OpenSSL](https://github.com/openssl/release-metadata), [curl](https://curl.se/docs/security.html), the CISA
  [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [endoflife.date](https://endoflife.date).
- Known flaws of any program: the [National Vulnerability Database](https://nvd.nist.gov) of NIST and [OSV](https://osv.dev), which holds
  the [GitHub Advisory Database](https://github.com/advisories). This product uses the NVD API but is not endorsed or certified by the NVD.

The licence of eNGF does not cover this data. Check these terms before using eNGF in a commercial product or service.

## References

The macOS settings checks follow the selection of the NIST macOS Security Compliance Project
(https://github.com/usnistgov/macos_security), licensed under CC BY 4.0
(https://creativecommons.org/licenses/by/4.0/). Its rule identifiers are cited; the checks were rewritten for eNGF
and differ from it. Ideas, but no code or text, were taken from drduh/macOS-Security-and-Privacy-Guide (MIT),
ataumo/macos_hardening (AGPL-3.0), beerisgood/macOS_Hardening (GPL-3.0) and lfit/itpol (CC BY-SA 4.0).

The Mac Benchmark (`Resources/MacBenchmark`, built by `scripts/build-mac-benchmark.py`) takes the recommendation
numbers and levels of the CIS Apple macOS Benchmarks, and most descriptions of its checks, adapted (shortened, markup
and notes removed, values filled in), from the rules of the NIST macOS Security Compliance Project
(https://github.com/usnistgov/macos_security) at commit 6be8866557dfd3b68c70cbf6b8b02dcf8c9a800d, licensed under
CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). Titles, reasons, the other descriptions and the way each
setting is read are eNGF's own. No text of the CIS Benchmarks is reproduced. CIS and CIS
Benchmarks are trademarks of the Center for Internet Security, Inc.; eNGF is not affiliated with or endorsed by the
Center for Internet Security, and the Mac Benchmark is not a CIS certification of any kind.
