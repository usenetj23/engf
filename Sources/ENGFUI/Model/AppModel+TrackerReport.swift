import Foundation
import ENGFCore

extension AppModel {
    public func trackerReport(range: TrackerReportRange) -> TrackerReport {
        _ = trafficRevision
        if trackerCache.version != dataVersion {
            trackerCache = TrackerReportCache(version: dataVersion)
        } else if let kept = trackerCache.reports[range] {
            return kept
        }
        let made = makeTrackerReport(range: range, now: clock())
        trackerCache.reports[range] = made
        return made
    }

    func makeTrackerReport(range: TrackerReportRange, now: Date) -> TrackerReport {
        let catalog = trackerCatalog
        if catalog.isEmpty { return TrackerReport() }
        let totals = connectionTotals.byHost(.trackers, since: range.start(before: now)) { catalog.match(host: $0) != nil }
        return TrackerReport(totals: totals, catalog: catalog)
    }
}
