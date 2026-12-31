import Foundation

public enum AppDoH {
    static let hosts: Set<String> = Set(ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.hosts))
    static let domains: [String] = ServiceCatalog.all.filter { $0.category == .encryptedDNS }.flatMap(\.domains)
    public static let listURL = URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-onlydomains.txt")!

    public static let browserEntityPrefix = "browser:"

    public static func domains(from parsed: BlocklistParser.Result) -> [String] {
        parsed.entries.filter { $0.kind == .host || $0.kind == .domain }.map(\.value)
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
