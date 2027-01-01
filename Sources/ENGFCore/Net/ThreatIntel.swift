import Foundation

public enum ThreatIntelProvider: String, CaseIterable, Identifiable, Sendable, Codable {
    case none, abuseipdb, otx, virustotal, opencti

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .none: tr("Disabled")
        case .abuseipdb: "AbuseIPDB"
        case .otx: "AlienVault OTX"
        case .virustotal: "VirusTotal"
        case .opencti: "OpenCTI"
        }
    }

    public var needsAPIKey: Bool { self != .none }
    public var needsBaseURL: Bool { self == .opencti }
}

public struct ThreatIntelVerdict: Sendable, Codable, Equatable {
    public enum Status: String, Sendable, Codable { case clean, suspicious, malicious, error }
    public enum Failure: String, Sendable, Codable {
        case rateLimited
        case unauthorized
        case other
    }

    public var ip: String
    public var provider: ThreatIntelProvider
    public var status: Status
    public var score: Int
    public var detail: String
    public var checkedAt: Date
    public var failure: Failure?
    public var rateLimit: ThreatIntelRateLimit?

    public init(ip: String, provider: ThreatIntelProvider, status: Status, score: Int, detail: String,
                checkedAt: Date = Date(), failure: Failure? = nil) {
        self.ip = ip; self.provider = provider; self.status = status; self.score = score; self.detail = detail
        self.checkedAt = checkedAt
        self.failure = failure ?? (status == .error ? .other : nil)
    }

    public var isBad: Bool { status == .malicious || status == .suspicious }
}

public struct ThreatIntelFetcher: Sendable {
    public var timeout: TimeInterval = 8

    let session: URLSession
    public init(session: URLSession = .shared) { self.session = session }

    public func check(ip: String, provider: ThreatIntelProvider, apiKey: String, baseURL: String = "") async -> ThreatIntelVerdict {
        guard provider != .none, !apiKey.isEmpty || provider == .none else {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0, detail: stored("No API key configured"))
        }
        guard let address = Self.shareable(ip) else {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0,
                                      detail: stored("Local addresses are never sent to a provider"))
        }
        do {
            switch provider {
            case .abuseipdb: return try await abuseipdb(ip: address, key: apiKey)
            case .otx: return try await otx(ip: address, key: apiKey)
            case .virustotal: return try await virustotal(ip: address, key: apiKey)
            case .opencti: return try await opencti(ip: address, token: apiKey, base: baseURL)
            case .none: return ThreatIntelVerdict(ip: ip, provider: .none, status: .error, score: 0, detail: stored("Threat intelligence is off"))
            }
        } catch let error as ProviderError {
            var verdict = ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0,
                                             detail: error.message, failure: error.failure)
            verdict.rateLimit = error.rateLimit
            return verdict
        } catch {
            return ThreatIntelVerdict(ip: ip, provider: provider, status: .error, score: 0, detail: String(error.localizedDescription.prefix(200)))
        }
    }

    public static func isShareable(_ ip: String) -> Bool { shareable(ip) != nil }

    static func shareable(_ ip: String) -> String? { IPAddress(ip).flatMap { $0.isShareable ? $0.description : nil } }

    struct ProviderError: Error {
        let failure: ThreatIntelVerdict.Failure
        let message: String
        var rateLimit: ThreatIntelRateLimit? = nil
    }

    static func unreadable() -> ProviderError {
        ProviderError(failure: .other, message: stored("The provider sent an answer eNGF could not read"))
    }


    private func abuseipdb(ip: String, key: String) async throws -> ThreatIntelVerdict {
        var components = URLComponents(string: "https://api.abuseipdb.com/api/v2/check")!
        components.queryItems = [URLQueryItem(name: "ipAddress", value: ip), URLQueryItem(name: "maxAgeInDays", value: "90")]
        let (data, rateLimit) = try await send(components.url!, headers: ["Key": key, "Accept": "application/json"])
        guard let found = Standing(data, .abuseIPDB) else { throw Self.unreadable() }
        let score = found.score, status = found.status, reports = found.other, network = found.names.joined(separator: ", ")
        let detail = network.isEmpty ? stored("confidence \(String(score))%, \(reports) reports")
            : stored("confidence \(String(score))%, \(reports) reports, \(network)")
        var verdict = ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: status, score: score, detail: detail)
        verdict.rateLimit = rateLimit
        return verdict
    }

    private func otx(ip: String, key: String) async throws -> ThreatIntelVerdict {
        let family = IPAddress(ip)?.isIPv6 == true ? "IPv6" : "IPv4"
        guard let url = URL(string: "https://otx.alienvault.com/api/v1/indicators/\(family)/\(ip)/general") else {
            throw ProviderError(failure: .other, message: stored("Not a valid address"))
        }
        let data = try await get(url, headers: ["X-OTX-API-KEY": key, "Accept": "application/json"])
        guard let found = Standing(data, .otx) else { throw Self.unreadable() }
        let count = found.score, names = found.names
        return ThreatIntelVerdict(ip: ip, provider: .otx, status: found.status, score: count,
                                  detail: names.isEmpty ? stored("\(count) pulses") : stored("\(count) pulses: \(names.joined(separator: ", "))"))
    }

    private func virustotal(ip: String, key: String) async throws -> ThreatIntelVerdict {
        guard let url = URL(string: "https://www.virustotal.com/api/v3/ip_addresses/\(ip)") else {
            throw ProviderError(failure: .other, message: stored("Not a valid address"))
        }
        let data = try await get(url, headers: ["x-apikey": key, "Accept": "application/json"])
        guard let found = Standing(data, .virusTotal) else { throw Self.unreadable() }
        return ThreatIntelVerdict(ip: ip, provider: .virustotal, status: found.status, score: found.score,
                                  detail: stored("\(String(found.score)) malicious / \(String(found.other)) suspicious"))
    }

    static func openCTIBaseURL(_ base: String) -> URL? {
        let trimmedBase = base.trimmingCharacters(in: .whitespacesAndNewlines)
        let withoutSlash = trimmedBase.hasSuffix("/") ? String(trimmedBase.dropLast()) : trimmedBase
        guard let baseURL = URL(string: withoutSlash), let scheme = baseURL.scheme?.lowercased(),
              let host = baseURL.host, !host.isEmpty,
              scheme == "https" || (scheme == "http" && AlertExplainer.isLoopback(withoutSlash)) else { return nil }
        return baseURL
    }

    private func opencti(ip: String, token: String, base: String) async throws -> ThreatIntelVerdict {
        guard let baseURL = Self.openCTIBaseURL(base) else {
            return ThreatIntelVerdict(ip: ip, provider: .opencti, status: .error, score: 0, detail: stored("OpenCTI address is not a valid URL"))
        }
        let query = """
        query($ip: String!) {
          stixCoreObjects(types: ["Indicator"], first: 10,
            filterGroup: { mode: and, filters: [{ key: "pattern", values: [$ip], operator: contains }] }) {
            edges { node { id name x_opencti_score ... on Indicator { pattern } } }
          }
        }
        """
        let body = try JSONSerialization.data(withJSONObject: ["query": query, "variables": ["ip": ip]])
        let url = baseURL.appendingPathComponent("graphql")
        let data = try await post(url, body: body, headers: ["Authorization": "Bearer \(token)", "Content-Type": "application/json"])
        guard let found = Standing(data, .openCTI, about: ip) else { throw Self.unreadable() }
        let count = found.other, names = found.names
        return ThreatIntelVerdict(ip: ip, provider: .opencti, status: found.status, score: found.score,
                                  detail: names.isEmpty ? stored("\(count) indicators") : stored("\(count) indicators: \(names.joined(separator: ", "))"))
    }

    struct Standing {
        var status = ThreatIntelVerdict.Status.clean
        var score = 0
        var other = 0
        var names: [String] = []

        init?(_ data: Data, _ kind: ForeignAnswer, about: String = "") {
            let read = kind.read(data, about: about) { r -> (UInt8, Int, Int, [String])? in
                guard let status = r.number(UInt8.self), let score = r.whole(), let other = r.whole(), let names = r.texts() else { return nil }
                return (status, score, other, names)
            }
            guard let read else { return nil }
            status = switch read.0 { case 0: .clean; case 1: .suspicious; default: .malicious }
            (score, other, names) = (read.1, read.2, read.3)
        }
    }


    private func get(_ url: URL, headers: [String: String]) async throws -> Data {
        try await send(url, headers: headers).0
    }

    private func send(_ url: URL, headers: [String: String]) async throws -> (Data, ThreatIntelRateLimit?) {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        try Self.ok(response, data: data)
        return (data, ThreatIntelRateLimit(response))
    }

    private func post(_ url: URL, body: Data, headers: [String: String]) async throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = "POST"
        request.httpBody = body
        for (k, v) in headers { request.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        try Self.ok(response, data: data)
        return data
    }

    static func ok(_ response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else {
            throw ProviderError(failure: .other, message: stored("The provider returned no HTTP status"))
        }
        switch http.statusCode {
        case 200..<300: break
        case 401, 403:
            throw ProviderError(failure: .unauthorized, message: stored("The provider failed: the API key was rejected"))
        case 429:
            throw ProviderError(failure: .rateLimited, message: stored("The provider failed: the request quota is used up"),
                                rateLimit: ThreatIntelRateLimit(response))
        default:
            throw ProviderError(failure: .other, message: stored("The provider failed: HTTP \(String(http.statusCode))"))
        }
        _ = data
    }
}

public struct ThreatIntelSchedule: Sendable {
    public static let verdictLifetime: TimeInterval = 24 * 3600
    public static let badVerdictLifetime: TimeInterval = 6 * 3600
    public static let failureBackoff: TimeInterval = 3600
    public static let rateLimitPause: TimeInterval = 3600

    private var retryAfter: [String: Date] = [:]
    private var pausedUntil: [ThreatIntelProvider: Date] = [:]
    private var rejectedKeys: [ThreatIntelProvider: String] = [:]

    public init() {}

    public func providerAvailable(_ provider: ThreatIntelProvider, apiKey: String, now: Date) -> Bool {
        if let rejected = rejectedKeys[provider], rejected == apiKey { return false }
        if let until = pausedUntil[provider], Self.holds(until, for: Self.rateLimitPause, now: now) { return false }
        return true
    }

    public func isDue(ip: String, provider: ThreatIntelProvider, apiKey: String,
                      verdict: ThreatIntelVerdict?, now: Date) -> Bool {
        guard providerAvailable(provider, apiKey: apiKey, now: now) else { return false }
        if let until = retryAfter[ip], Self.holds(until, for: Self.failureBackoff, now: now) { return false }
        if let verdict, verdict.provider == provider, Self.isFresh(verdict, now: now) { return false }
        return true
    }

    public static func isFresh(_ verdict: ThreatIntelVerdict, now: Date) -> Bool {
        verdict.provider == .abuseipdb
            ? ThreatIntelCache.day(verdict.checkedAt) == ThreatIntelCache.day(now)
            : Due.isRecent(verdict.checkedAt, within: verdict.isBad ? badVerdictLifetime : verdictLifetime, now: now)
    }

    private static func holds(_ until: Date, for span: TimeInterval, now: Date) -> Bool {
        now < until && Due.isRecent(until.addingTimeInterval(-span), within: span, now: now)
    }

    public mutating func record(_ verdict: ThreatIntelVerdict, apiKey: String, now: Date) {
        guard verdict.status == .error else {
            retryAfter[verdict.ip] = nil
            return
        }
        retryAfter[verdict.ip] = now.addingTimeInterval(Self.failureBackoff)
        switch verdict.failure {
        case .rateLimited: pausedUntil[verdict.provider] = now.addingTimeInterval(Self.rateLimitPause)
        case .unauthorized: rejectedKeys[verdict.provider] = apiKey
        case .other, nil: break
        }
    }

    public mutating func prune(now: Date) {
        retryAfter = retryAfter.filter { Self.holds($0.value, for: Self.failureBackoff, now: now) }
        pausedUntil = pausedUntil.filter { Self.holds($0.value, for: Self.rateLimitPause, now: now) }
    }
}


public struct VirusTotalReport: Sendable, Hashable {
    public enum Target: Sendable, Hashable {
        case address(String), domain(String), url(String)
        case file(String)

        public var text: String {
            switch self { case .address(let t), .domain(let t), .url(let t), .file(let t): t }
        }
        public var kind: String {
            switch self { case .address: tr("Address"); case .domain: tr("Domain"); case .url: "URL"; case .file: tr("File") }
        }

        public static func detect(_ input: String) -> Target? {
            let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !text.isEmpty, text.utf8.count <= 2048, !text.contains(where: \.isWhitespace) else { return nil }
            if IPAddress(text) != nil { return ThreatIntelFetcher.shareable(text).map(Target.address) }
            if text.contains("://") {
                guard let url = URL(string: text), let scheme = url.scheme?.lowercased(), ["http", "https", "ftp"].contains(scheme),
                      let host = url.host(percentEncoded: false)?.trimmingCharacters(in: ["[", "]"]),
                      IPAddress(host) != nil ? ThreatIntelFetcher.isShareable(host) : DomainName.isShareable(host) else { return nil }
                return withoutUser(url, text).map(Target.url)
            }
            if text.utf8.count == 64, text.utf8.allSatisfy({ Character(Unicode.Scalar($0)).isHexDigit }) { return .file(text.lowercased()) }
            let host = DomainName.normalize(text)
            guard DomainName.isShareable(host) else { return nil }
            return .domain(host)
        }

        private static func withoutUser(_ url: URL, _ text: String) -> String? {
            let server = text.components(separatedBy: "://").dropFirst().joined(separator: "://").prefix { !"/?#\\".contains($0) }
            guard url.user != nil || url.password != nil || server.contains("@") else { return text }
            guard var parts = URLComponents(url: url, resolvingAgainstBaseURL: false) else { return nil }
            parts.user = nil
            parts.password = nil
            guard let cut = parts.url, cut.user == nil, cut.password == nil, cut.host == url.host else { return nil }
            return cut.absoluteString
        }

        var path: String {
            switch self {
            case .address(let ip): "ip_addresses/\(ip)"
            case .domain(let name): "domains/\(name)"
            case .file(let hash): "files/\(hash)"
            case .url(let text):
                "urls/" + Data(text.utf8).base64EncodedString().replacingOccurrences(of: "+", with: "-")
                    .replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
            }
        }

        public var pageURL: URL? {
            switch self {
            case .address(let ip): URL(string: "https://www.virustotal.com/gui/ip-address/\(ip)")
            case .domain(let name): URL(string: "https://www.virustotal.com/gui/domain/\(name)")
            case .file(let hash): URL(string: "https://www.virustotal.com/gui/file/\(hash)")
            case .url(let text):
                text.addingPercentEncoding(withAllowedCharacters: .alphanumerics).flatMap { URL(string: "https://www.virustotal.com/gui/search/\($0)") }
            }
        }
    }

    public var target: Target
    public var found: Bool
    public var malicious = 0
    public var suspicious = 0
    public var harmless = 0
    public var undetected = 0
    public var reputation: Int?
    public var categories: [String] = []
    public var lastAnalysis: Date?
    public var owner: String?
    public var asn: Int?
    public var country: String?
    public var network: String?
    public var registrar: String?
    public var created: Date?
    public var title: String?
    public var finalURL: String?
    public var fileName: String?
    public var threatLabel: String?
    public var tags: [String] = []
    public var flaggedBy: [String] = []
    public var communityHarmless = 0
    public var communityMalicious = 0

    public var summary: String {
        guard found else { return "\(target.kind) \(target.text): VirusTotal has no record of it." }
        var lines = ["\(target.kind): \(target.text)",
                     "VirusTotal engines: \(malicious) malicious, \(suspicious) suspicious, \(harmless) harmless, \(undetected) undetected"]
        if let owner { lines.append("Network owner: \(owner)" + (asn.map { ", AS\($0)" } ?? "")) }
        if let country { lines.append("Country: \(country)") }
        if let registrar { lines.append("Registrar: \(registrar)" + (created.map { ", created \($0.formatted(date: .abbreviated, time: .omitted))" } ?? "")) }
        if let fileName { lines.append("File name: \(fileName)") }
        if let threatLabel { lines.append("Threat label: \(threatLabel)") }
        if let title { lines.append("Page title: \(title)") }
        if let finalURL, finalURL != target.text { lines.append("Ends at: \(finalURL)") }
        if let reputation { lines.append("Community reputation: \(reputation) (\(communityMalicious) malicious votes, \(communityHarmless) harmless)") }
        if !categories.isEmpty { lines.append("Categories: \(categories.joined(separator: ", "))") }
        if !tags.isEmpty { lines.append("Tags: \(tags.joined(separator: ", "))") }
        if !flaggedBy.isEmpty { lines.append("Flagged by: \(flaggedBy.joined(separator: "; "))") }
        return lines.joined(separator: "\n")
    }

    public var status: ThreatIntelVerdict.Status {
        malicious >= 3 ? .malicious : (malicious >= 1 || suspicious >= 2) ? .suspicious : .clean
    }
}

public struct VirusTotalFailure: Error, LocalizedError, Sendable {
    public let message: String
    public let retryAfter: TimeInterval?
    public init(message: String, retryAfter: TimeInterval? = nil) { self.message = message; self.retryAfter = retryAfter }
    public var errorDescription: String? { message }
}

extension ThreatIntelFetcher {
    public func virusTotal(_ target: VirusTotalReport.Target, apiKey: String) async throws -> VirusTotalReport {
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: tr("No API key configured")) }
        guard let url = URL(string: "https://www.virustotal.com/api/v3/" + target.path) else {
            throw VirusTotalFailure(message: tr("Not something VirusTotal can look up"))
        }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue(apiKey, forHTTPHeaderField: "x-apikey")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
            if (response as? HTTPURLResponse)?.statusCode == 404 { return VirusTotalReport(target: target, found: false) }
            try Self.ok(response, data: data)
            guard let report = Self.virusTotalReport(data, target: target) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: shown(error.message))
        }
    }

    static func virusTotalReport(_ data: Data, target: VirusTotalReport.Target) -> VirusTotalReport? {
        ForeignAnswer.virusTotalReport.read(data) { r in
            var report = VirusTotalReport(target: target, found: true)
            guard let malicious = r.whole(), let suspicious = r.whole(), let harmless = r.whole(), let undetected = r.whole(),
                  let reputation = r.optionalWhole(), let analyzed = r.optionalWhole(), let asn = r.optionalWhole(), let created = r.optionalWhole(),
                  let categories = r.texts(), let owner = r.optionalText(), let country = r.optionalText(), let network = r.optionalText(),
                  let registrar = r.optionalText(), let fileName = r.optionalText(), let threat = r.optionalText(), let title = r.optionalText(),
                  let finalURL = r.optionalText(), let tags = r.texts(), let votesFor = r.whole(), let votesAgainst = r.whole(),
                  let flaggedBy = r.texts() else { return nil }
            func date(_ seconds: Int?) -> Date? { seconds.map { Date(timeIntervalSince1970: TimeInterval($0)) } }
            (report.malicious, report.suspicious, report.harmless, report.undetected) = (malicious, suspicious, harmless, undetected)
            (report.reputation, report.asn, report.lastAnalysis, report.categories) = (reputation, asn, date(analyzed), categories)
            (report.owner, report.country, report.network, report.registrar) = (owner, country, network, registrar)
            if case .file = target { (report.fileName, report.threatLabel) = (fileName, threat) } else { report.created = date(created) }
            (report.title, report.finalURL, report.tags, report.flaggedBy) = (title, finalURL, tags, flaggedBy)
            (report.communityHarmless, report.communityMalicious) = (votesFor, votesAgainst)
            return report
        }
    }
}


public struct ThreatIntelAccount: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var provider: ThreatIntelProvider
    public var apiKey: String
    public var baseURL: String
    public var dailyLimit: Int?

    public static let primaryID = UUID(uuidString: "00000000-0000-0000-0000-00000000A001")!

    public init(id: UUID = UUID(), provider: ThreatIntelProvider, apiKey: String = "", baseURL: String = "", dailyLimit: Int? = nil) {
        self.id = id; self.provider = provider; self.apiKey = apiKey; self.baseURL = baseURL; self.dailyLimit = dailyLimit
    }

    public var isConfigured: Bool {
        provider != .none && (!provider.needsAPIKey || !apiKey.isEmpty) && (!provider.needsBaseURL || !baseURL.isEmpty)
    }
}
