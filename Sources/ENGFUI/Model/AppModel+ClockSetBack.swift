import ENGFCore
import Foundation

extension AppModel {
    func connectionsToJudge(now: Date) -> ConnectionList {
        let day = connectionsSince(now.addingTimeInterval(-86_400))
        guard let newest = day.first, Due.isAhead(newest.lastSeen, now: now) else { return day }
        return day[day.partitionPoint { !Due.isAhead($0.lastSeen, now: now) }..<day.endIndex]
    }

    func settleMarks(now: Date) {
        func settled(_ marks: [String: Date]) -> [String: Date]? {
            guard marks.values.contains(where: { Due.isAhead($0, now: now) }) else { return nil }
            return marks.mapValues { Due.isAhead($0, now: now) ? now : $0 }
        }
        if let cleared = settings.alertsClearedAt, Due.isAhead(cleared, now: now) { updateSettings { $0.alertsClearedAt = nil } }
        if let marks = settled(handledCriticals) { handledCriticals = marks; persistHandledCriticals() }
        if let marks = settled(handledReactions) { handledReactions = marks; persistHandledReactions() }
        if newApps.settle(at: now) { persistNewApps() }
        if offenseLedger.settle(at: now) { persistOffenseLedger() }
        stickyAlerts = stickyAlerts.filter { !Due.isAhead($0.value.occurredAt, now: now) }
        killChainFed = killChainFed.filter { !Due.isAhead($0.value, now: now) }
        customFed = customFed.filter { !Due.isAhead($0.value, now: now) }
    }
}
