import Foundation
import CryptoKit

extension AppSettings {
    public static let shodanSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A002")!
    public static let censysSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A003")!
    public static let urlscanSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A004")!
    public static let openHashSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A005")!

    public static let webhookSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A006")!

    public static func parkedSecretID(_ provider: String) -> UUID {
        let hex = SHA256.hash(data: Data("engf.threat-intel.parked.\(provider)".utf8)).prefix(16).map { String(format: "%02x", $0) }.joined()
        let parts = [0..<8, 8..<12, 12..<16, 16..<20, 20..<32].map { range in
            String(hex.dropFirst(range.lowerBound).prefix(range.count))
        }
        return UUID(uuidString: parts.joined(separator: "-")) ?? ThreatIntelAccount.primaryID
    }

    public mutating func chooseThreatIntelProvider(_ provider: ThreatIntelProvider) {
        guard provider != threatIntelProvider else { return }
        if threatIntelProvider != .none {
            if threatIntelAPIKey.isEmpty {
                threatIntelParkedKeys.removeValue(forKey: threatIntelProvider.rawValue)
            } else {
                threatIntelParkedKeys[threatIntelProvider.rawValue] = threatIntelAPIKey
            }
        }
        threatIntelProvider = provider
        let parked = threatIntelParkedKeys.removeValue(forKey: provider.rawValue) ?? ""
        threatIntelAPIKey = provider == .none ? ""
            : !parked.isEmpty ? parked : threatIntelBackups.first { $0.provider == provider }?.apiKey ?? ""
    }

    public var secrets: [UUID: String] {
        var all = [ThreatIntelAccount.primaryID: threatIntelAPIKey, Self.shodanSecretID: shodanAPIKey, Self.censysSecretID: censysToken,
                   Self.urlscanSecretID: urlscanAPIKey, Self.openHashSecretID: openHashToken, Self.webhookSecretID: webhookURL]
        for account in threatIntelBackups { all[account.id] = account.apiKey }
        for (provider, key) in threatIntelParkedKeys { all[Self.parkedSecretID(provider)] = key }
        return all
    }

    public mutating func replaceSecrets(_ value: (_ id: UUID, _ current: String) -> String) {
        threatIntelAPIKey = value(ThreatIntelAccount.primaryID, threatIntelAPIKey)
        shodanAPIKey = value(Self.shodanSecretID, shodanAPIKey)
        censysToken = value(Self.censysSecretID, censysToken)
        urlscanAPIKey = value(Self.urlscanSecretID, urlscanAPIKey)
        openHashToken = value(Self.openHashSecretID, openHashToken)
        webhookURL = value(Self.webhookSecretID, webhookURL)
        for i in threatIntelBackups.indices { threatIntelBackups[i].apiKey = value(threatIntelBackups[i].id, threatIntelBackups[i].apiKey) }
        threatIntelParkedKeys = threatIntelParkedKeys.reduce(into: [:]) { $0[$1.key] = value(Self.parkedSecretID($1.key), $1.value) }
    }
}
