import Foundation
import AppKit
import ENGFCore

extension AppModel {
    func makeReport(period: ComparisonPeriod, now: Date = Date()) -> ReportModel {
        let names = Dictionary(rules.map { ($0.id, $0.displayName(appGroups: appGroups)) }, uniquingKeysWith: { first, _ in first })
        let window = period.windows(now: now)
        let blocked = ConnectionList(connectionsSince(window.current.start).filter { $0.attemptsRefused > 0 })
        let sums = ConnectionSums(blocked, in: connectionTotals, period: .init(flowTraffic, window.resolution, from: window.current.start,
                                                                               countsOpenings: flowCountsSince.map { $0 <= window.current.start } ?? false))
        let refused = Dictionary(zip(blocked.map(\.id), sums.refused()), uniquingKeysWith: { first, _ in first })
        return ReportModel.build(period: period, now: now, ledger: ledger, connections: connections, refused: refused, ruleNames: names,
                                 alerts: securityAlerts, showLocations: settings.showLocations, versions: configurationVersions,
                                 audit: securityAudit, macCheck: macCheck, benchmark: macBenchmark)
    }

    func reportFileName(period: ComparisonPeriod, now: Date = Date()) -> String {
        let day = now.formatted(Date.ISO8601FormatStyle(timeZone: .current).year().month().day())
        return "eNGF Report \(Localization.inEnglish { period.title }) \(day).pdf"
    }

    func exportReport(period: ComparisonPeriod) -> ModelError? {
        let panel = NSSavePanel()
        panel.title = tr("Export Report")
        panel.prompt = tr("Export")
        panel.allowedContentTypes = [.pdf]
        panel.canCreateDirectories = true
        panel.nameFieldStringValue = reportFileName(period: period)
        guard panel.runVisibly() == .OK, let url = panel.url else { return nil }
        guard let data = ReportPDF.data(for: makeReport(period: period)) else {
            return ModelError(title: tr("Couldn’t export the report"), message: tr("The report could not be drawn."))
        }
        do { try data.write(to: url, options: .atomic); return nil }
        catch { return ModelError(title: tr("Couldn’t export the report"), message: error.localizedDescription) }
    }

    static func resolveReportFolder(_ bookmark: Data?) -> URL? {
        guard let bookmark else { return nil }
        var stale = false
        return try? URL(resolvingBookmarkData: bookmark, options: .withSecurityScope, relativeTo: nil, bookmarkDataIsStale: &stale)
    }

    static func reportFolderBookmark(for url: URL) throws -> Data {
        try url.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
    }

    func runScheduledReportIfDue(now: Date) {
        let schedule = settings.reportSchedule
        guard let period = schedule.period, isLoaded, reportTask == nil,
              schedule.isDue(lastRun: settings.reportLastRun, now: now),
              Due.isDue(reportLastAttempt, every: 3_600, now: now),
              let folder = Self.resolveReportFolder(settings.reportFolderBookmark) else { return }
        reportLastAttempt = now
        guard let data = ReportPDF.data(for: makeReport(period: period, now: now)) else {
            log.error("Scheduled report could not be drawn")
            return
        }
        let file = folder.appendingPathComponent(reportFileName(period: period, now: now))
        reportTask = Task {
            defer { reportTask = nil }
            let opened = folder.startAccessingSecurityScopedResource()
            defer { if opened { folder.stopAccessingSecurityScopedResource() } }
            do {
                try await Task.detached(priority: .utility) { try data.write(to: file, options: .atomic) }.value
                updateSettings { $0.reportLastRun = now }
            } catch {
                log.error("Scheduled report failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }
}
