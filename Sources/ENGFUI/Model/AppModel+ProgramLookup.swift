import Foundation
import ENGFCore

extension AppModel {
    func offersProgramLookup(_ app: AppIdentity) -> Bool {
        let features = features
        return (features.programs || features.virusTotal) && app.signing.kind != .appleSystem && app.path.hasPrefix("/")
    }

    func offersProgramScan(_ app: AppIdentity) -> Bool { app.signing.kind != .appleSystem && app.path.hasPrefix("/") }

    public func lookUpAtOpenHash(_ sha256: String) async {
        guard settings.lookUpPrograms else {
            openHashProblems[sha256] = tr("Turn on Look up programs at OpenHash in Settings, Intelligence, to ask OpenHash.")
            return
        }
        if let until = openHashPausedUntil, clock() < until {
            openHashProblems[sha256] = tr("OpenHash takes no more lookups until \(until.formatted(date: .omitted, time: .shortened))")
            return
        }
        guard openHashBusy.insert(sha256).inserted else { return }
        defer { openHashBusy.remove(sha256) }
        do {
            openHashReports[sha256] = try await threatIntelFetcher.openHash(sha256: sha256, token: settings.openHashToken)
            openHashProblems[sha256] = nil
        } catch {
            let failure = error as? VirusTotalFailure
            if let wait = failure?.retryAfter { openHashPausedUntil = clock().addingTimeInterval(min(max(wait, 1), 86_400)) }
            openHashProblems[sha256] = failure?.message ?? String(error.localizedDescription.prefix(200))
        }
    }

    func scanWithAtomscan(path: String, sha256: String) {
        if let running = atomScanTasks[sha256] {
            running.cancel()
            return
        }
        atomScanProblems[sha256] = nil
        atomScanTasks[sha256] = Task {
            do throws(AtomScanFailure) {
                atomScanReports[sha256] = try await AtomScanner.scan(file: path, sha256: sha256)
            } catch {
                atomScanProblems[sha256] = error.message
            }
            atomScanTasks[sha256] = nil
        }
    }

    func programResults(for alert: PendingAlert) -> [(text: String, isWarning: Bool)] {
        guard let sha256 = alertProgramHashes[alert.id] else { return [] }
        var lines: [(String, Bool)] = []
        if let report = openHashReports[sha256] {
            lines.append((tr("OpenHash, program: \(report.title)") + (report.reason.map { " (\($0))" } ?? ""), report.isWarning))
        }
        if let report = virusTotalReports[sha256] {
            let flagged = report.malicious + report.suspicious
            lines.append((report.found ? tr("VirusTotal, program: \(flagged) of \(flagged + report.harmless + report.undetected) flag it")
                                       : tr("VirusTotal, program: no record"), flagged > 0))
        }
        return lines.map { (text: $0.0, isWarning: $0.1) }
    }

    func programFacts(for alert: PendingAlert) -> [String] {
        guard let sha256 = alertProgramHashes[alert.id] else { return [] }
        return [openHashReports[sha256]?.summary, virusTotalReports[sha256]?.summary].compactMap { $0 }
    }
}
