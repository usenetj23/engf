import ENGFRust
import Foundation

public struct OpenHashReport: Sendable, Hashable {
    public enum Verdict: UInt8, Sendable, CaseIterable { case benign, dualUse, suspicious, hostile, unclear, noRecord, busy, unavailable }

    public var sha256: String
    public var verdict: Verdict
    public var isReviewed = false
    public var reason: String?
    public var package: String?
    public var findings: [String] = []
    public var analyzedAt: Date?

    public init(sha256: String, verdict: Verdict) { self.sha256 = sha256; self.verdict = verdict }

    init?(_ answer: Data, sha256: String) {
        let hash = Array(sha256.utf8)
        var reader = WireReader(Array(answer).withUnsafeBufferPointer { json in
            WireReader.filled { engf_openhash_read(json.baseAddress, json.count, hash, hash.count, $0, $1) }
        })
        guard let verdict = reader.number(UInt8.self).flatMap(Verdict.init), let isReviewed = reader.flag(),
              let reason = reader.optionalText(), let package = reader.optionalText(), let findings = reader.list({ $0.text() }),
              let isDated = reader.flag(), let seconds = reader.number(Int64.self) else { return nil }
        self.init(sha256: sha256, verdict: verdict)
        (self.isReviewed, self.reason, self.package, self.findings) = (isReviewed, reason, package, findings)
        analyzedAt = isDated ? Date(timeIntervalSince1970: TimeInterval(seconds)) : nil
    }

    public var title: String {
        switch verdict {
        case .benign: tr("Benign")
        case .dualUse: tr("Dual use")
        case .suspicious: tr("Suspicious")
        case .hostile: tr("Hostile")
        case .unclear: tr("No verdict")
        case .noRecord: tr("No record")
        case .busy, .unavailable: tr("No answer")
        }
    }

    public var isWarning: Bool { [.dualUse, .suspicious, .hostile].contains(verdict) }

    public var pageURL: URL? { URL(string: "https://sha256.is/\(sha256)") }

    public var summary: String { Localization.inEnglish { facts } }

    private var facts: String {
        var lines = ["OpenHash on the program's file (SHA-256 \(sha256)): \(title)" + (isReviewed ? ", ruled by a person" : "")]
        if verdict == .noRecord { lines.append("It was never analyzed, which says nothing about its safety.") }
        if let reason { lines.append("Reason: \(reason)") }
        if !findings.isEmpty { lines.append("Findings: \(findings.joined(separator: "; "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    static let openHashAddress = "https://api.atomdrift.org/v1/lookup?sha256="

    public func openHash(sha256: String, token: String) async throws -> OpenHashReport {
        guard case .file(let hash)? = VirusTotalReport.Target.detect(sha256), let url = URL(string: Self.openHashAddress + hash) else {
            throw VirusTotalFailure(message: tr("Not a SHA-256"))
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if !token.isEmpty { request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization") }
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        do {
            try Self.ok(response, data: data)
        } catch let error as ProviderError {
            switch error.failure {
            case .rateLimited:
                throw VirusTotalFailure(message: tr("OpenHash takes no more lookups for now"), retryAfter: error.rateLimit?.retryAfter)
            case .unauthorized: throw VirusTotalFailure(message: tr("OpenHash refused the request. Check the token in Settings, Intelligence."))
            case .other: throw VirusTotalFailure(message: shown(error.message))
            }
        }
        guard let report = OpenHashReport(data, sha256: hash) else {
            throw VirusTotalFailure(message: tr("OpenHash sent an answer eNGF could not read"))
        }
        switch report.verdict {
        case .busy: throw VirusTotalFailure(message: tr("OpenHash is busy, try again later"))
        case .unavailable: throw VirusTotalFailure(message: tr("OpenHash could not answer"))
        default: return report
        }
    }
}
