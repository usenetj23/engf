import Foundation


public struct C2Profile: Sendable, Hashable {
    public let name: String
    public let framework: String
    public let threatType: String
    public let ja3: String?
    public let ja4: String?
    public let confidence: Int
    public let severity: String
    public let source: String
    public let provenance: String
    public let description: String

    public init(name: String, framework: String, threatType: String, ja3: String?, ja4: String?,
                confidence: Int, severity: String, source: String, provenance: String, description: String) {
        self.name = name; self.framework = framework; self.threatType = threatType
        self.ja3 = ja3; self.ja4 = ja4; self.confidence = confidence; self.severity = severity
        self.source = source; self.provenance = provenance; self.description = description
    }

    public var alertSeverity: AlertSeverity? { AlertSeverity(rawValue: severity) }
}

public struct C2Hit: Sendable, Hashable {
    public enum MatchedBy: String, Sendable, Hashable { case ja3, ja4 }

    public let profile: C2Profile
    public let matchedBy: MatchedBy

    public init(profile: C2Profile, matchedBy: MatchedBy) {
        self.profile = profile; self.matchedBy = matchedBy
    }

    public var name: String { profile.name }
    public var framework: String { profile.framework }
    public var confidence: Int { profile.confidence }
    public var severity: String { profile.severity }
    public var description: String { profile.description }
}


public struct C2Index: Sendable {
    private let byJA3: [String: C2Profile]
    private let byJA4: [String: C2Profile]

    public init(profiles: [C2Profile]) {
        byJA3 = Dictionary(profiles.compactMap { profile in profile.ja3.map { ($0.lowercased(), profile) } },
                           uniquingKeysWith: { first, _ in first })
        byJA4 = Dictionary(profiles.compactMap { profile in profile.ja4.map { ($0.lowercased(), profile) } },
                           uniquingKeysWith: { first, _ in first })
    }

    public func lookup(ja3: String?, ja4: String?) -> C2Hit? {
        if let ja3 {
            let key = ja3.trimmingCharacters(in: .whitespaces).lowercased()
            if let profile = byJA3[key] { return C2Hit(profile: profile, matchedBy: .ja3) }
        }
        if let ja4 {
            let key = ja4.trimmingCharacters(in: .whitespaces).lowercased()
            if let profile = byJA4[key] { return C2Hit(profile: profile, matchedBy: .ja4) }
        }
        return nil
    }

    public var ja3ProfileCount: Int { byJA3.count }
    public var ja4ProfileCount: Int { byJA4.count }
}


public enum C2Fingerprints {
    public static let tableVersion = "1.0"
    public static let tableUpdatedUTC = "2026-11-08T14:50:00Z"

    public static let profiles: [C2Profile] = [
        C2Profile(name: "Cobalt Strike Beacon (Default)", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "a0e9f5d64349fb13191bc781f81f42e1", ja4: nil,
                    confidence: 95, severity: "critical", source: "Fox-IT Cobalt Strike C2 research / Salesforce JA3 repository / abuse.ch",
                    provenance: "Public OSINT (Fox-IT C2 tracking & Salesforce JA3 community)",
                    description: "Cobalt Strike default malleable HTTPS beacon profile"),
        C2Profile(name: "Cobalt Strike Beacon (Malleable Cloudflare/Amazon)", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "72a589da586844d7f0818ce684948eea", ja4: nil,
                    confidence: 90, severity: "critical", source: "Mandiant Threat Intelligence C2 reports / abuse.ch",
                    provenance: "Public OSINT (Mandiant APT tracking)",
                    description: "Cobalt Strike malleable C2 profile mimicking common CDN TLS parameters"),
        C2Profile(name: "Cobalt Strike Java HTTPS Stager", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "b32309a26951912be7dba376398aaa3b", ja4: nil,
                    confidence: 90, severity: "critical", source: "Fox-IT Cobalt Strike C2 research / Salesforce JA3 repository",
                    provenance: "Public OSINT (Salesforce JA3 community)",
                    description: "Cobalt Strike Java-based stager / beacon ClientHello"),
        C2Profile(name: "Cobalt Strike WinINet Client", framework: "Cobalt Strike", threatType: "botnet_cc", ja3: "1cfa8a2308cf22529cb6ccad3b2be5c1", ja4: nil,
                    confidence: 85, severity: "critical", source: "JPCERT/CC Cobalt Strike analysis & Indicators",
                    provenance: "Public OSINT (JPCERT/CC technical report)",
                    description: "Cobalt Strike beacon running over WinINet transport"),
        C2Profile(name: "Sliver C2 Go crypto/tls Default", framework: "Sliver", threatType: "botnet_cc", ja3: "857e4e1124b89b4391e605d8f3ec1bf7", ja4: nil,
                    confidence: 90, severity: "critical", source: "BishopFox Sliver C2 documentation & abuse.ch telemetry",
                    provenance: "Public OSINT (BishopFox Sliver open-source release)",
                    description: "Sliver C2 framework default Go crypto/tls ClientHello profile"),
        C2Profile(name: "Sliver C2 mTLS Implant", framework: "Sliver", threatType: "botnet_cc", ja3: "3eb7e099a80e15264b1842831f13b567", ja4: nil,
                    confidence: 95, severity: "critical", source: "BishopFox Sliver C2 mutual TLS telemetry",
                    provenance: "Public OSINT (Sliver mTLS listener default)",
                    description: "Sliver C2 mutual-TLS (mTLS) listener connection profile"),
        C2Profile(name: "Havoc C2 Demon Agent", framework: "Havoc", threatType: "botnet_cc", ja3: "6525167667d4f9b4fb9b4c0b46487e8e", ja4: nil,
                    confidence: 95, severity: "critical", source: "Sekoia.io Threat Intelligence Havoc C2 analysis",
                    provenance: "Public OSINT (Sekoia.io C2 research)",
                    description: "Havoc C2 Demon agent default ClientHello fingerprint"),
        C2Profile(name: "Mythic C2 Agent Profile", framework: "Mythic", threatType: "botnet_cc", ja3: "24b455b55239a5893a743c3a9366e435", ja4: nil,
                    confidence: 90, severity: "critical", source: "Mythic C2 open-source agent documentation",
                    provenance: "Public OSINT (Mythic framework agent profiles)",
                    description: "Mythic C2 agent standard HTTPS payload egress profile"),
        C2Profile(name: "Metasploit Meterpreter reverse_https", framework: "Metasploit", threatType: "botnet_cc", ja3: "e7d705a3286e19ea42f587b344ee6865", ja4: nil,
                    confidence: 95, severity: "critical", source: "Salesforce JA3 repository / SANS Internet Storm Center",
                    provenance: "Public OSINT (Salesforce JA3 community database)",
                    description: "Metasploit Meterpreter reverse_https default stager ClientHello"),
        C2Profile(name: "Metasploit Windows HTTPS Stager", framework: "Metasploit", threatType: "botnet_cc", ja3: "51c64c77e60f3980eea90869b68c58a8", ja4: nil,
                    confidence: 90, severity: "critical", source: "Salesforce JA3 repository",
                    provenance: "Public OSINT (Salesforce JA3 community database)",
                    description: "Metasploit legacy Windows HTTPS stager ClientHello"),
        C2Profile(name: "AsyncRAT / QuasarRAT C2 Client", framework: "AsyncRAT", threatType: "botnet_cc", ja3: "0cce74b019b5bfb18861f10d73809618", ja4: nil,
                    confidence: 90, severity: "critical", source: "abuse.ch MalwareBazaar / ThreatFox C2 indicator reports",
                    provenance: "Public OSINT (abuse.ch threat feed)",
                    description: "AsyncRAT / QuasarRAT .NET SslStream default ClientHello"),
        C2Profile(name: "PoshC2 Agent Profile", framework: "PoshC2", threatType: "botnet_cc", ja3: "595bf7c83f9829f00a0e98031d2ccbf6", ja4: nil,
                    confidence: 90, severity: "critical", source: "Nettitude PoshC2 documentation & research",
                    provenance: "Public OSINT (Nettitude open-source research)",
                    description: "PoshC2 PowerShell / C# implant egress profile"),
        C2Profile(name: "Brute Ratel C4 Badger", framework: "Brute Ratel", threatType: "botnet_cc", ja3: "d860d5e1ff7b30f3ab71df27f6daec98", ja4: nil,
                    confidence: 95, severity: "critical", source: "Palo Alto Networks Unit 42 Brute Ratel C4 analysis",
                    provenance: "Public OSINT (Palo Alto Unit 42 research)",
                    description: "Brute Ratel C4 badger payload default HTTPS egress profile"),
    ]

    public static func lookup(ja3: String?, ja4: String?) -> C2Hit? {
        index.lookup(ja3: ja3, ja4: ja4)
    }

    public static let index = C2Index(profiles: profiles)

    public static var ja3ProfileCount: Int { index.ja3ProfileCount }
    public static var ja4ProfileCount: Int { index.ja4ProfileCount }
}
