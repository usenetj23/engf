import ENGFCore

enum DNSEncryption: String {
    case on = "On"
    case localOnly = "Local only"
    case off = "Off"
    case bypassed = "Bypassed"
    case network = "Network DNS"
    case backup = "Backup server"
    case failing = "Not answering"

    var title: String {
        switch self {
        case .on: tr("On")
        case .localOnly: tr("Local only")
        case .off: tr("Off")
        case .bypassed: tr("Bypassed")
        case .network: tr("Network DNS")
        case .backup: tr("Backup server")
        case .failing: tr("Not answering")
        }
    }

    init(enabled: Bool, upstream: String, resolverRunning: Bool, proxyActive: Bool, bypassed: Bool = false, networkDNS: Bool = false,
         health: DNSUpstreamHealth = .healthy) {
        guard enabled else { self = .off; return }
        if let exception = Self.exception(proxyActive: proxyActive, bypassed: bypassed, networkDNS: networkDNS, health: health) {
            self = exception
        } else if !Self.isEncrypted(upstream) || !(resolverRunning || proxyActive) {
            self = .off
        } else {
            self = proxyActive ? .on : .localOnly
        }
    }

    private static func exception(proxyActive: Bool, bypassed: Bool, networkDNS: Bool, health: DNSUpstreamHealth) -> DNSEncryption? {
        if networkDNS { return .network }
        guard proxyActive else { return nil }
        if bypassed { return .bypassed }
        switch health {
        case .noneAnswers: return .failing
        case .usingBackup: return .backup
        case .healthy: return nil
        }
    }

    private static func isEncrypted(_ upstream: String) -> Bool {
        guard let servers = DNSUpstreamSet.parse(upstream).set?.upstreams, !servers.isEmpty else { return false }
        return !servers.contains { server in
            if case .plain = server.kind { true } else { false }
        }
    }
}

extension AppModel {
    var dnsEncryption: DNSEncryption {
        DNSEncryption(enabled: settings.dnsProtectionEnabled, upstream: settings.dnsUpstreamURL,
                      resolverRunning: dnsResolverRunning, proxyActive: dnsProxyState == .active, bypassed: dnsBypassed,
                      networkDNS: networkDNSUntil != nil, health: dnsUpstreamHealth)
    }
}
