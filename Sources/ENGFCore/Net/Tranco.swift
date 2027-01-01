import Foundation

public struct TrancoRank: Sendable, Hashable {
    public struct Day: Sendable, Hashable { public var date: String; public var rank: Int }

    public var domain: String
    public var days: [Day]

    public init(domain: String, days: [Day]) { self.domain = domain; self.days = days }

    public var isListed: Bool { !days.isEmpty }
    public var latest: Int? { days.first?.rank }
    public var best: Int? { days.map(\.rank).min() }

    public var summary: String {
        guard let latest else { return "Tranco: \(domain) is not among the most popular sites of the past 30 days." }
        return "Tranco: \(domain) ranks \(latest) among popular sites (best \(best ?? latest) in \(days.count) days)."
    }
}

extension ThreatIntelFetcher {
    public func tranco(domain: String) async throws -> TrancoRank {
        let name = DomainName.normalize(domain)
        guard DomainName.isShareable(name), URL(string: "https://tranco-list.eu/api/ranks/domain/\(name)") != nil else {
            throw VirusTotalFailure(message: tr("Not a domain Tranco can look up"))
        }
        var request = URLRequest(url: URL(string: "https://tranco-list.eu/api/ranks/domain/\(name)")!, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: request, atMost: 1_048_576, delegate: SameHostRedirects())
        if (response as? HTTPURLResponse)?.statusCode == 429 { throw VirusTotalFailure(message: tr("Tranco allows one query a second, try again")) }
        do { try Self.ok(response, data: data) } catch let error as ProviderError { throw VirusTotalFailure(message: shown(error.message)) }
        guard let rank = Self.trancoRank(data, domain: name) else { throw VirusTotalFailure(message: tr("Tranco sent an answer eNGF could not read")) }
        return rank
    }

    static func trancoRank(_ data: Data, domain: String) -> TrancoRank? {
        ForeignAnswer.tranco.read(data) { r in
            r.list { r in r.text().flatMap { date in r.whole().map { TrancoRank.Day(date: date, rank: $0) } } }.map { TrancoRank(domain: domain, days: $0) }
        }
    }
}
