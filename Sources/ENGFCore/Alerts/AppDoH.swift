import Foundation

public enum AppDoH {
    static let hosts: Set<String> = Set(ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.hosts))
    static let domains: [String] = ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.domains)
    static let addresses: Set<String> = Set([
        "8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844",
        "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001",
        "9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9",
    ].compactMap { IPAddress($0)?.description })
    static let httpsPort: UInt16 = 443
    public static let listURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt")!

    public static func findings(connections: [Connection], ownBundleID: String, updated: Set<String> = []) -> [SecurityAlert] {
        var byServer: [String: [Connection]] = [:]
        for c in connections where c.direction == .outgoing && c.endpoint.port == httpsPort {
            guard let server = service(c.endpoint, updated: updated), !isAllowed(c.app, ownBundleID: ownBundleID) else { continue }
            byServer[server, default: []].append(c)
        }
        return byServer.map { server, conns in
            let names = Array(Set(conns.map(\.app.name))).sorted()
            return SecurityAlert(kind: .appDoH, severity: .warning,
                                 message: "\(names.joined(separator: ", ")) looked up names over HTTPS at \(server), past the DNS of this Mac",
                                 entity: server, appNames: names, occurredAt: conns.map(\.lastSeen).max() ?? .distantPast)
        }
    }

    static func service(_ endpoint: Endpoint, updated: Set<String> = []) -> String? {
        if let host = endpoint.host.map(DomainName.normalize), !host.isEmpty,
           hosts.contains(host) || domains.contains(where: { host == $0 || host.hasSuffix("." + $0) }) || covers(updated, host) {
            return host
        }
        guard let address = IPAddress(endpoint.ip)?.description, addresses.contains(address) else { return nil }
        return endpoint.host.map(DomainName.normalize).flatMap { $0.isEmpty ? nil : $0 } ?? address
    }

    static func covers(_ list: Set<String>, _ host: String) -> Bool {
        guard !list.isEmpty else { return false }
        var name = Substring(host)
        while true {
            if list.contains(String(name)) { return true }
            guard let dot = name.firstIndex(of: ".") else { return false }
            name = name[name.index(after: dot)...]
        }
    }

    public static func domains(from parsed: BlocklistParser.Result) -> [String] {
        parsed.entries.filter { $0.kind == .host || $0.kind == .domain }.map(\.value)
    }

    static func isAllowed(_ app: AppIdentity, ownBundleID: String) -> Bool {
        KnownBrowsers.isVerifiedBrowser(app) || DirectDNS.isSystemOrOwn(app, ownBundleID: ownBundleID)
    }
}

public struct DoHList: Codable, Sendable, Equatable {
    public var domains: [String]
    public var updatedAt: Date
    public var checkedAt: Date
    public var refreshInterval: TimeInterval?
    public var lastError: String?
    public var etag: String?
    public var lastModified: String?

    public var validators: BlocklistDownload.Validators { .init(etag: etag, lastModified: lastModified) }

    public init(domains: [String], updatedAt: Date, checkedAt: Date, refreshInterval: TimeInterval? = nil, lastError: String? = nil) {
        self.domains = domains; self.updatedAt = updatedAt; self.checkedAt = checkedAt
        self.refreshInterval = refreshInterval; self.lastError = lastError
    }

    public static func isDue(_ list: DoHList?, now: Date) -> Bool {
        guard let list else { return true }
        let interval = list.lastError == nil ? list.refreshInterval : BlocklistDownload.retryInterval
        return BlocklistSubscription.isDue(updatedAt: list.checkedAt, interval: interval, now: now)
    }
}
