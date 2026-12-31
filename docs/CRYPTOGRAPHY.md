# Cryptography in eNGF

Every place eNGF uses cryptography, what it protects, how it holds up against a quantum computer, and the plan to move
the parts that do not. Written on 2026-12-13, after the joint statement of Anthropic and OpenAI (2026-12-05) on
weaknesses found in "some of the cryptography that protects the internet" and the call to speed up the move to the
NIST post-quantum standards. That statement names no algorithm; it says the NIST post-quantum standards are not
affected. This document assumes the worst case for classical public-key cryptography (RSA, elliptic curves).

## Principle

Post-quantum cryptography replaces public-key cryptography, not symmetric ciphers. The NIST standards are a key
encapsulation mechanism (ML-KEM, FIPS 203) and signatures (ML-DSA, FIPS 204; SLH-DSA, FIPS 205). Data is still
encrypted with a symmetric cipher; ML-KEM only delivers its key. So in eNGF:

* **Data at rest and in files**: AES-256-GCM. A quantum computer (Grover) halves the effective key length, which leaves
  AES-256 at about 128 bits. AES-128 is not used anywhere.
* **A key handed to someone else** (another Mac, a recipient): hybrid X-Wing (ML-KEM-768 with X25519) through HPKE, never
  classical ECDH alone.
* **Anything signed**: ML-DSA-65 or ML-DSA-87, beside the classical signature while older systems need it.
* **Hashes for integrity**: SHA-256 or longer.
* **Key from a password**: PBKDF2-HMAC-SHA256. A quantum computer adds nothing beyond Grover here; the password is the
  limit, as it is classically.

Availability (Apple CryptoKit documentation, checked 2026-12-13): `MLKEM768`, `MLKEM1024`, `MLDSA65`, `MLDSA87`,
`XWingMLKEM768X25519` and the HPKE suite `XWingMLKEM768X25519_SHA256_AES_GCM_256` from macOS 26.0, also with keys in
the Secure Enclave (`SecureEnclave.MLKEM768`, `SecureEnclave.MLDSA65`, ...). eNGF supports macOS 15, so every
post-quantum path needs `#available(macOS 26, *)` and a stated behaviour for older systems.

## Inventory

| Where | What | Protects | Quantum standing | Action |
| --- | --- | --- | --- | --- |
| `Store/AtRestVault.swift` | AES-256-GCM, random 256-bit key in the Keychain (this device only, after first unlock) | the filter's saved configuration, its list of known programs (`programs.sealed`) and, with a key of its own, the evidence of findings; a configuration without the `ENGFENC1` marker is read as plain on purpose (encryption off, or no key at save time), and only root can write the folder; the other two are never kept plain | sound | none |
| `Archive/KeyedBackup.swift` | AES-256-GCM, key by PBKDF2-HMAC-SHA256 (600 000 iterations, 16-byte salt), header authenticated | backup with service keys | sound; the password is the limit | add a recipient mode (plan 2) |
| `Models/FeedCredentials.swift`, `AppModel+Secrets.swift` | Keychain generic passwords, not synchronizable | API keys | Apple's Keychain | none |
| `Archive/RuleSync.swift` | SHA-256 only to remember offers already reviewed; files are plain JSON | rules shared through a sync folder (OneDrive, iCloud Drive) | plain by default; with "Encrypt for trusted Macs" (`SyncSeal.swift`) sealed with X-Wing HPKE and AES-256-GCM, signed with ML-DSA-65 | done on macOS 26 (plan 1) |
| `eNGF/SparkleUpdater.swift`, `App/Info.plist` `SUPublicEDKey` | Sparkle EdDSA (Ed25519) on each update, plus Apple Developer ID and notarization | which code is installed on a Mac that runs the filter | Ed25519 and Apple's certificate signatures are classical | add an ML-DSA signature (plan 3) |
| `Extension/ENGFFilter/IPCServer.swift`, `eNGF/NetworkExtensionBackend.swift` | XPC peers must meet a code signing requirement (Apple anchor, bundle id, team, and in a release build a Developer ID certificate; `EndpointIPC.peerRequirement`) | app and filter talking | local; rests on Apple's code signatures | Apple's |
| `Backend/AppIdentityResolver.swift`, `InternetAccessPolicyLoader.swift`, `eNGF/SelfCheck.swift` | `SecCode`/`SecStaticCode` validity checks | which program a connection belongs to, own integrity | Apple's code signatures | Apple's |
| `Export/SyslogForwarder.swift` | TLS 1.2 or later, optional SHA-256 certificate pin | log forwarding | key exchange is the system's choice | require TLS 1.3 (plan 4) |
| `Tools/NetworkSiteProbes.swift`, every `URLSession` download (blocklists, GeoIP, threat intelligence, webhook) | system TLS, `SecTrustEvaluateWithError` | downloads and lookups | key exchange is the system's choice | verify what macOS 26 negotiates (plan 4) |
| `Export/AuditLog.swift` | SHA-256 hash chain, optionally forwarded with each entry to syslog | the audit log cannot be changed unnoticed; a syslog server that keeps the hashes also sees entries cut off or rewritten | sound (collision search stays far out of reach) | none |
| `ExtensionHealth`, `InterpreterScript`, `BinaryDetails`, `MCPWatch`, `Tripwire`, `ThreatIntelCache`, `AlertExport`, `ServiceCatalog` | SHA-256 | file and content fingerprints, cache keys | sound | none |
| `Net/TlsFingerprint.swift` | MD5 | JA3 fingerprint, a public identifier format | not a security function | none |
| SQLite database `engf.sqlite` | none of its own | rules, history | relies on FileVault | see open questions |

## Plan

1. **Rule sync, encrypted and signed.** Done (`Archive/SyncSeal.swift`, `AppModel+SealedSync.swift`). Each Mac gets an X-Wing key pair and an ML-DSA-65 key pair, private keys in the
   login Keychain of that Mac (service `io.github.usenetj23.engf.app.sync`, not synchronizable; the Secure Enclave is a
   later step). A Mac publishes its public keys in the
   sync folder once; the user confirms a new peer by comparing a short fingerprint on both Macs. Each file is sealed
   with HPKE (`XWingMLKEM768X25519_SHA256_AES_GCM_256`) to every confirmed peer and signed with ML-DSA-65; a reader
   refuses a file whose signature does not verify against a confirmed peer. A newer file from the same Mac is required: an older one
   is set aside as a replay. With encryption on, no plain file is written or read. macOS 15 to 25 cannot take part.
   Plain sync stays only as an explicit choice.
2. **Backup with keys for a Mac.** Beside the password mode, seal the backup to a confirmed peer's X-Wing key: no
   password to guess, nothing a stolen file reveals. The password mode stays for a Mac that is gone.
3. **Update channel.** Sign each release (appcast item and DMG digest) with ML-DSA-65 when it is made, key in the
   release Keychain; ship the public key in `Info.plist`. On macOS 26 the app refuses an update whose ML-DSA signature
   does not verify, in addition to Sparkle's EdDSA and Apple's checks. Older systems keep today's checks.
4. **TLS.** Set syslog TLS to 1.3 at least. Find out from Apple's documentation which key exchange groups `URLSession`
   and Network framework offer on macOS 26 (whether hybrid ML-KEM is used) and record it here; eNGF does not choose the
   group itself.

## Open questions

* The database is not encrypted by eNGF. Encrypting it with SQLite alone is not possible without a dependency
  (SQLCipher); FileVault covers a stolen Mac. A decision is needed before anything is built.
* PBKDF2 is the only key derivation from a password in Apple's frameworks; a memory-hard function (Argon2id, scrypt)
  would need a dependency.
