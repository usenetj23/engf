import Foundation

public struct UrlscanReport: Sendable, Hashable {
    public var target: String
    public var total: Int
    public var historyDays: Int?
    public var date: String?
    public var url: String?
    public var title: String?
    public var server: String?
    public var network: String?
    public var country: String?
    public var address: String?
    public var tags: [String] = []
    public var scanID: UUID?

    public init(target: String, total: Int) { self.target = target; self.total = total }

    public var pageURL: URL? { scanID.flatMap { URL(string: "https://urlscan.io/result/\($0.uuidString.lowercased())/") } }

    public var summary: String {
        guard total > 0 else { return "urlscan.io has no scan of \(target)." }
        var lines = ["urlscan.io, \(target): \(total) scans"]
        if let date { lines.append("Latest scan: \(date)") }
        if let network { lines.append("Network: \(network)") }
        if !tags.isEmpty { lines.append("Tags given by people who scanned it: \(tags.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    public func urlscan(target: String, apiKey: String) async throws -> UrlscanReport {
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: "No urlscan.io API key configured") }
        guard let query = Self.urlscanQuery(target) else { throw VirusTotalFailure(message: "Local names and addresses are never sent to a provider") }
        var components = URLComponents(string: "https://urlscan.io/api/v1/search/")
        components?.queryItems = [URLQueryItem(name: "q", value: query), URLQueryItem(name: "size", value: "20")]
        guard let url = components?.url else { throw VirusTotalFailure(message: "Not a valid address") }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue(apiKey, forHTTPHeaderField: "API-Key")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
            if (response as? HTTPURLResponse)?.statusCode == 429 { throw VirusTotalFailure(message: "urlscan.io rate limit reached, try again later") }
            try Self.ok(response, data: data)
            guard let report = Self.urlscanReport(data, target: target) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: error.message)
        }
    }

    static func urlscanQuery(_ target: String) -> String? {
        if IPAddress(target) != nil { return isShareable(target) ? "page.ip:\"\(target)\"" : nil }
        let name = DomainName.normalize(target)
        let local = [".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".corp", ".test"]
        guard name.contains("."), DomainName.isValid(name), !local.contains(where: name.hasSuffix) else { return nil }
        return "page.domain:\"\(name)\""
    }

    static func urlscanReport(_ data: Data, target: String) -> UrlscanReport? {
        guard data.count <= 4_000_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let results = root["results"] as? [[String: Any]] else { return nil }
        var report = UrlscanReport(target: target, total: (root["total"] as? Int) ?? results.count)
        report.historyDays = root["search_date_limit_days"] as? Int
        func text(_ value: Any?, _ length: Int) -> String? {
            guard let raw = value as? String else { return nil }
            let clean = String(raw.components(separatedBy: .controlCharacters).joined(separator: " ").prefix(length))
            return clean.isEmpty ? nil : clean
        }
        if let latest = results.first {
            let page = latest["page"] as? [String: Any], task = latest["task"] as? [String: Any]
            report.scanID = (latest["_id"] as? String).flatMap(UUID.init(uuidString:))
            report.date = text(task?["time"], 10)
            report.url = text(page?["url"], 200)
            report.title = text(page?["title"], 120)
            report.server = text(page?["server"], 60)
            report.network = text(page?["asnname"], 80)
            report.country = text(page?["country"], 2)
            report.address = text(page?["ip"], 45)
        }
        var tags: [String] = []
        for result in results.prefix(20) {
            for tag in ((result["task"] as? [String: Any])?["tags"] as? [Any]) ?? [] {
                if let tag = text(tag, 40), !tags.contains(tag) { tags.append(tag) }
            }
        }
        report.tags = Array(tags.prefix(10))
        return report
    }
}
