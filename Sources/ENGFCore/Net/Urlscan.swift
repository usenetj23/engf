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
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: tr("No urlscan.io API key configured")) }
        guard let query = Self.urlscanQuery(target) else { throw VirusTotalFailure(message: tr("Local names and addresses are never sent to a provider")) }
        var components = URLComponents(string: "https://urlscan.io/api/v1/search/")
        components?.queryItems = [URLQueryItem(name: "q", value: query), URLQueryItem(name: "size", value: "20")]
        guard let url = components?.url else { throw VirusTotalFailure(message: tr("Not a valid address")) }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue(apiKey, forHTTPHeaderField: "API-Key")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
            if (response as? HTTPURLResponse)?.statusCode == 429 { throw VirusTotalFailure(message: tr("urlscan.io rate limit reached, try again later")) }
            try Self.ok(response, data: data)
            guard let report = Self.urlscanReport(data, target: target) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: shown(error.message))
        }
    }

    static func urlscanQuery(_ target: String) -> String? {
        if IPAddress(target) != nil { return shareable(target).map { "page.ip:\"\($0)\"" } }
        let name = DomainName.normalize(target)
        guard DomainName.isShareable(name) else { return nil }
        return "page.domain:\"\(name)\""
    }

    static func urlscanReport(_ data: Data, target: String) -> UrlscanReport? {
        ForeignAnswer.urlscan.read(data) { r in
            guard let total = r.whole(), let days = r.optionalWhole(), let scan = r.optionalText(), let date = r.optionalText(), let url = r.optionalText(),
                  let title = r.optionalText(), let server = r.optionalText(), let network = r.optionalText(), let country = r.optionalText(),
                  let address = r.optionalText(), let tags = r.texts() else { return nil }
            var report = UrlscanReport(target: target, total: total)
            (report.historyDays, report.scanID, report.tags) = (days, scan.flatMap(UUID.init(uuidString:)), tags)
            (report.date, report.url, report.title, report.server) = (date, url, title, server)
            (report.network, report.country, report.address) = (network, country, address)
            return report
        }
    }
}
