import Foundation

extension AppSettings {
    public static let shodanSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A002")!
    public static let censysSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A003")!
    public static let urlscanSecretID = UUID(uuidString: "00000000-0000-0000-0000-00000000A004")!

    public var secrets: [UUID: String] {
        var all = [ThreatIntelAccount.primaryID: threatIntelAPIKey, Self.shodanSecretID: shodanAPIKey, Self.censysSecretID: censysToken,
                   Self.urlscanSecretID: urlscanAPIKey]
        for account in threatIntelBackups { all[account.id] = account.apiKey }
        return all
    }

    public mutating func replaceSecrets(_ value: (_ id: UUID, _ current: String) -> String) {
        threatIntelAPIKey = value(ThreatIntelAccount.primaryID, threatIntelAPIKey)
        shodanAPIKey = value(Self.shodanSecretID, shodanAPIKey)
        censysToken = value(Self.censysSecretID, censysToken)
        urlscanAPIKey = value(Self.urlscanSecretID, urlscanAPIKey)
        for i in threatIntelBackups.indices { threatIntelBackups[i].apiKey = value(threatIntelBackups[i].id, threatIntelBackups[i].apiKey) }
    }
}
