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
- [Wiretap](https://github.com/aixisstudio/Wiretap) (AGPL-3.0-or-later): detectors rewritten in Swift from its Python
  code. Among them are application traffic baselines, presence patterns, generated domain names, the anomaly score,
  attack stages, custom and Sigma rules, AI tool watching, suspicious processes, TLS fingerprints, traffic
  classification and local network devices. Each file names its source. The table of C2 fingerprints is CC0.
  Wiretap is itself derived from [PCYBOX Orbis](https://github.com/Mister-iks/pcybox-orbis) by Ibrahima Khalilou Lahi
  Samb (AGPL-3.0).

## Bundled data

- Hardware vendors (`Resources/OUI`): the public registry of the [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/).

## Data from online services

Looked up only when you ask, and kept under the owner's terms:

- Port statistics: [SANS Internet Storm Center](https://isc.sans.edu), [CC BY-NC-SA 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). The
  Center allows using it to protect your own network, a company's too, but not reselling it ([terms](https://isc.sans.edu/api/)).
- [Shodan InternetDB](https://internetdb.shodan.io): free for non-commercial use; using it to make money needs an enterprise
  licence from Shodan.

The licence of eNGF does not cover this data. Check these terms before using eNGF in a commercial product or service.
