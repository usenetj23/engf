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

    public static func refreshInterval(from text: String) -> TimeInterval? {
        for line in leadingLines(of: text) {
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
        for line in leadingLines(of: text) {
            guard let hash = line.firstIndex(of: "#") else { break }
            let comment = line[line.index(after: hash)...]
            guard let range = comment.range(of: "title:", options: .caseInsensitive) else { continue }
            let title = String(comment[range.upperBound...]).trimmingCharacters(in: .whitespaces)
            if !title.isEmpty { return title }
        }
        let last = URL(string: url)?.lastPathComponent ?? url
        return last.hasSuffix(".txt") ? String(last.dropLast(4)) : last
    }

    static func leadingLines(of text: String, limit: Int = 40) -> [Substring] {
        var lines: [Substring] = []
        var rest = text[...]
        while lines.count < limit, !rest.isEmpty {
            guard let end = rest.firstIndex(where: \.isNewline) else { lines.append(rest); break }
            lines.append(rest[..<end])
            rest = rest[rest.index(after: end)...]
        }
        return lines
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
