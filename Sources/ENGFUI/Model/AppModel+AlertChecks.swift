import Foundation
import ENGFCore

extension AppModel {
    public func checkTargets(for alert: PendingAlert) -> (ip: String?, host: String?) {
        let endpoint = alert.endpoint
        guard endpoint.onLocalSubnet != true else { return (nil, nil) }
        let ip = ThreatIntelFetcher.isShareable(endpoint.ip) ? endpoint.ip : nil
        let host = endpoint.host.flatMap { IPAddress($0) == nil && Self.trancoDomain(of: $0) != nil ? $0 : nil }
        return (ip, host)
    }

    var hasLookupServices: Bool {
        let features = features
        return features.lookups || features.popularity || features.programs
    }

    func hasSomethingToCheck(_ alert: PendingAlert) -> Bool {
        let (ip, host) = checkTargets(for: alert), features = features
        return ((ip != nil || host != nil) && (features.lookups || features.popularity)) || offersProgramLookup(alert.app)
    }

    var alertShowsInsight: Bool {
        let features = features
        return features.ai || features.lookups || features.popularity || features.programs
    }

    public func checkResults(for alert: PendingAlert) -> [(text: String, isWarning: Bool)] {
        let (ip, host) = checkTargets(for: alert)
        var lines: [(String, Bool)] = programResults(for: alert)
        if let ip {
            var answers = reputationAnswers(forIP: ip)
            if answers.isEmpty, let verdict = threatVerdicts[ip] { answers = [verdict] }
            lines += answers.map { ("\($0.provider.title): \(Self.answerText($0.status))", $0.status != .clean) }
        }
        for target in [host, ip].compactMap({ $0 }) {
            guard let report = virusTotalReports[target] else { continue }
            let engines = report.malicious + report.suspicious + report.harmless + report.undetected
            lines.append((report.found ? tr("VirusTotal \(target): \(report.malicious + report.suspicious) of \(engines) flag it")
                                       : tr("VirusTotal \(target): no record"), report.malicious + report.suspicious > 0))
        }
        if let ip, let report = shodanReports[ip] {
            let ports = report.ports.prefix(6).map(String.init).joined(separator: ", ")
            let count = report.vulnerabilities.count
            let found = count == 0 ? tr("Shodan: ports \(ports)") : tr("Shodan: ports \(ports), \(count) known flaws")
            lines.append((report.found ? found : tr("Shodan: no record"), !report.vulnerabilities.isEmpty))
        }
        if let ip, let report = censysReports[ip] {
            lines.append((report.found ? tr("Censys: \(report.services.count) services") : tr("Censys: no record"),
                          !report.threats.isEmpty || !report.vulnerabilities.isEmpty))
        }
        if let target = Self.urlscanTarget(host: host, ip: ip), let report = urlscanReports[target] {
            lines.append((report.total > 0 ? tr("urlscan.io: \(report.total) scans") : tr("urlscan.io: no scan"), false))
        }
        if let host, let domain = Self.trancoDomain(of: host), let rank = trancoRanks[domain] {
            lines.append((rank.latest.map { tr("Tranco: \(domain) ranks \(String($0))") } ?? tr("Tranco: \(domain) is not ranked"), false))
        }
        return lines.map { (text: $0.0, isWarning: $0.1) }
    }

    func hasLookedUp(_ alert: PendingAlert) -> Bool {
        if !programResults(for: alert).isEmpty { return true }
        let (ip, host) = checkTargets(for: alert)
        if let ip, !reputationAnswers(forIP: ip).isEmpty || shodanReports[ip] != nil || censysReports[ip] != nil { return true }
        if [host, ip].compactMap({ $0 }).contains(where: { virusTotalReports[$0] != nil || urlscanReports[$0] != nil }) { return true }
        return host.flatMap(Self.trancoDomain(of:)).map { trancoRanks[$0] != nil } ?? false
    }

    func reputationDisagreement(for alert: PendingAlert) -> String? {
        guard let ip = checkTargets(for: alert).ip else { return nil }
        let answers = reputationAnswers(forIP: ip).filter { $0.status != .error }
        guard Set(answers.map(\.status)).count > 1 else { return nil }
        let counts = [ThreatIntelVerdict.Status.clean, .suspicious, .malicious].compactMap { status -> String? in
            let count = answers.filter { $0.status == status }.count
            guard count > 0 else { return nil }
            return switch status {
            case .clean: tr("\(count) clean")
            case .suspicious: tr("\(count) suspicious")
            case .malicious: tr("\(count) malicious")
            case .error: nil
            }
        }
        return tr("Services disagree: \(counts.joined(separator: ", "))")
    }

    private static func answerText(_ status: ThreatIntelVerdict.Status) -> String {
        switch status {
        case .clean: tr("clean")
        case .suspicious: tr("suspicious")
        case .malicious: tr("malicious")
        case .error: tr("error")
        }
    }

    func isAIAnswerOutdated(for alert: PendingAlert) -> Bool {
        guard aiExplanation(for: alert.id.uuidString) != nil, let heard = aiHeardChecks[alert.id.uuidString] else { return false }
        return heard != checkFacts(for: alert)
    }

    func checkFacts(for alert: PendingAlert) -> [String] {
        let (ip, host) = checkTargets(for: alert)
        var lines = programFacts(for: alert)
        if let ip {
            let answers = reputationFacts(forIP: ip)
            if !answers.isEmpty { lines.append(answers) }
            else if let verdict = threatVerdicts[ip] { lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(verdict.detail)") }
        }
        lines += [host, ip].compactMap { $0 }.compactMap { virusTotalReports[$0]?.summary }
        if let ip { lines += [shodanReports[ip]?.summary, censysReports[ip]?.summary].compactMap { $0 } }
        if let target = Self.urlscanTarget(host: host, ip: ip), let report = urlscanReports[target] { lines.append(report.summary) }
        if let host, let domain = Self.trancoDomain(of: host), let rank = trancoRanks[domain] { lines.append(rank.summary) }
        return lines
    }
}
