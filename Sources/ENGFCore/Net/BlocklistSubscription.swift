import Foundation

public enum BlocklistSubscription {
    public static let defaultRefreshInterval: TimeInterval = 86_400
    public static let minimumRefreshInterval: TimeInterval = 3_600
    public static let maximumRefreshInterval: TimeInterval = 7 * 86_400

    public static let presets: [(name: String, url: String)] = [
        (name: "HaGeZi Multi Light", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt"),
        (name: "HaGeZi Multi Normal", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt"),
        (name: "Steven Black hosts", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        (name: "Peter Lowe ad servers", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"),
        (name: "CERT Polska domains", url: "https://hole.cert.pl/domains/v2/domains.txt"),
        (name: "HaGeZi Threat Intelligence Feeds (medium)", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt"),
        (name: "KADhosts", url: "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt"),
        (name: "Tor exit nodes (Tor Project)", url: "https://check.torproject.org/torbulkexitlist"),
        (name: "Botnet command servers (Feodo Tracker)", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
        (name: "DoH, VPN and proxy bypass (HaGeZi)", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass-onlydomains.txt"),
    ]

    public static func normalizedURL(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !s.contains(" ") else { return nil }
        if !s.contains("://") { s = "https://" + s }
        guard var parts = URLComponents(string: s),
              let scheme = parts.scheme?.lowercased(), scheme == "http" || scheme == "https",
              let host = parts.host?.lowercased(), !host.isEmpty else { return nil }
        parts.scheme = scheme
        parts.host = host
        return parts.string
    }

    public static func refreshInterval(from text: String) -> TimeInterval? {
        for line in text.split(whereSeparator: \.isNewline).prefix(40) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { continue }
            guard let first = trimmed.first, first == "#" || first == "!" || first == "[" else { break }
            let comment = trimmed.dropFirst()
            guard let range = comment.range(of: "expires:", options: .caseInsensitive) else { continue }
            return parseDuration(String(comment[range.upperBound...]))
        }
        return nil
    }

    public static func suggestedName(url: String, text: String) -> String {
        for line in text.split(separator: "\n", omittingEmptySubsequences: false).prefix(40) {
            guard let hash = line.firstIndex(of: "#") else { break }
            let comment = line[line.index(after: hash)...]
            guard let range = comment.range(of: "title:", options: .caseInsensitive) else { continue }
            let title = String(comment[range.upperBound...]).trimmingCharacters(in: .whitespaces)
            if !title.isEmpty { return title }
        }
        let last = URL(string: url)?.lastPathComponent ?? url
        return last.hasSuffix(".txt") ? String(last.dropLast(4)) : last
    }

    public static func isDue(updatedAt: Date, interval: TimeInterval?, now: Date) -> Bool {
        now >= updatedAt.addingTimeInterval(interval ?? defaultRefreshInterval)
    }

    private static func parseDuration(_ raw: String) -> TimeInterval? {
        let words = raw.lowercased().split(separator: " ").prefix(4)
        var number: Double?
        var unit: String?
        for w in words {
            if number == nil, let d = Double(w), d.isFinite, d > 0 { number = d; continue }
            let u = String(w).trimmingCharacters(in: .punctuationCharacters)
            if ["minute", "minutes", "hour", "hours", "day", "days", "week", "weeks"].contains(u) { unit = u; break }
        }
        guard let n = number, let unit else { return nil }
        let seconds: TimeInterval
        switch unit {
        case "minute", "minutes": seconds = n * 60
        case "hour", "hours": seconds = n * 3_600
        case "day", "days": seconds = n * 86_400
        default: seconds = n * 7 * 86_400
        }
        return min(max(seconds, minimumRefreshInterval), maximumRefreshInterval)
    }
}

public struct BlocklistFetcher: Sendable {
    private let session: URLSession

    public init(session: URLSession? = nil) {
        if let session { self.session = session; return }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 300
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        self.session = URLSession(configuration: config)
    }

    public func fetch(_ urlString: String) async throws -> String {
        guard let url = URL(string: urlString) else { throw URLError(.unsupportedURL) }
        let (data, response) = try await session.data(from: url)
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            throw URLError(.badServerResponse, userInfo: [NSLocalizedDescriptionKey: "The list server replied \(http.statusCode)."])
        }
        guard data.count <= BlocklistParser.maxBytes else { throw CocoaError(.fileReadTooLarge) }
        return String(decoding: data, as: UTF8.self)
    }
}
