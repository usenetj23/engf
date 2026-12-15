import Foundation
import NetworkExtension
import ENGFCore
import ENGFUI

struct SystemDNSSettings: SystemDNSController {
    func state() async throws -> SystemDNSState {
        let manager = NEDNSSettingsManager.shared()
        try await manager.loadFromPreferences()
        guard let settings = manager.dnsSettings else { return .none }
        let resolver: EncryptedDNS? = if let https = settings as? NEDNSOverHTTPSSettings, let url = https.serverURL {
            .https(url: url, servers: settings.servers)
        } else if let tls = settings as? NEDNSOverTLSSettings, let name = tls.serverName {
            .tls(name: name, servers: settings.servers)
        } else {
            nil
        }
        return manager.isEnabled ? .active(resolver) : .waiting(resolver)
    }

    func save(_ resolver: EncryptedDNS) async throws {
        let manager = NEDNSSettingsManager.shared()
        try await manager.loadFromPreferences()
        switch resolver {
        case .https(let url, let servers):
            let settings = NEDNSOverHTTPSSettings(servers: servers)
            settings.serverURL = url
            manager.dnsSettings = settings
        case .tls(let name, let servers):
            let settings = NEDNSOverTLSSettings(servers: servers)
            settings.serverName = name
            manager.dnsSettings = settings
        }
        manager.localizedDescription = "eNGF"
        try await manager.saveToPreferences()
    }

    func remove() async throws {
        let manager = NEDNSSettingsManager.shared()
        try await manager.loadFromPreferences()
        guard manager.dnsSettings != nil else { return }
        try await manager.removeFromPreferences()
    }
}
