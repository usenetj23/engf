import ENGFRust
import Foundation

public struct OnlineFlaws: Sendable, Hashable, Codable {
    public enum Source: String, Sendable, Hashable, Codable, CaseIterable { case nvd = "NVD", osv = "OSV" }

    public struct Answer: Sendable, Hashable, Codable {
        static let maximumKept = 100

        public var source: Source
        public var checkedAt: Date
        public var flaws: [FlawReport.Flaw]
        public var count: Int
        public var open: Int
        public var isPart: Bool

        public init(_ source: Source, checkedAt: Date, flaws: [FlawReport.Flaw], isPart: Bool = false) {
            (self.source, self.checkedAt, self.isPart) = (source, checkedAt, isPart)
            self.flaws = Array(FlawReport.sorted(flaws).prefix(Self.maximumKept))
            open = flaws.count(where: \.mayApply)
            count = flaws.count - open
        }
    }

    public private(set) var answers: [Answer] = []

    public init(_ answers: [Answer] = []) { answers.forEach { add($0) } }

    public mutating func add(_ answer: Answer) {
        answers = (answers.filter { $0.source != answer.source } + [answer]).sorted { $0.source.rawValue < $1.source.rawValue }
    }

    public var sources: [Source] { answers.map(\.source) }
    public var flaws: [FlawReport.Flaw] {
        var seen: Set<String> = []
        return FlawReport.sorted(answers.flatMap(\.flaws).filter { seen.insert($0.id).inserted })
    }
    public var count: Int { max(flaws.count { !$0.mayApply }, answers.map(\.count).max() ?? 0) }
    public var open: Int { max(flaws.count(where: \.mayApply), answers.map(\.open).max() ?? 0) }
    public var isPart: Bool { answers.contains(where: \.isPart) }
    public var checkedAt: Date { answers.map(\.checkedAt).max() ?? .distantPast }
    public var hasExploited: Bool { flaws.contains { $0.isExploited && !$0.mayApply } }
}

extension ThreatIntelFetcher {
    static let osvAddress = "https://api.osv.dev/v1/query"
    static let osvMaximumBytes = 32 << 20

    public func osvFlaws(of package: String, version: String) async throws -> (flaws: [FlawReport.Flaw], isPart: Bool) {
        struct Question: Encodable {
            struct Package: Encodable { let name: String, ecosystem = "npm" }
            let version: String, package: Package
        }
        guard let url = URL(string: Self.osvAddress) else { throw Self.osvUnreadable }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(Question(version: version, package: .init(name: package)))
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 429 { throw VirusTotalFailure(message: tr("OSV takes no more questions for now"), retryAfter: Self.nvdPause) }
        guard status == 200 else { throw VirusTotalFailure(message: tr("OSV could not answer (HTTP \(String(status)))")) }
        guard data.count <= Self.osvMaximumBytes, let found = await Self.read({ Self.flaws(data, package: package, version: version) }) else { throw Self.osvUnreadable }
        return found
    }

    private static var osvUnreadable: VirusTotalFailure { VirusTotalFailure(message: tr("OSV sent an answer eNGF could not read")) }

    static func flaws(_ answer: Data, package: String, version: String) -> (flaws: [FlawReport.Flaw], isPart: Bool)? {
        let package = Array(package.utf8), version = Array(version.utf8)
        var reader = WireReader(answer.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled { engf_osv_flaws(bytes.baseAddress, bytes.count, package, package.count, version, version.count, $0, $1) }
        })
        guard let flaws = reader.list(FlawReport.Flaw.init), let isPart = reader.flag() else { return nil }
        return (flaws, isPart)
    }
}
