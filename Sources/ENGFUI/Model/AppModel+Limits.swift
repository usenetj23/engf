
import Foundation
import ENGFCore

extension AppModel {
    public func appLimit(for app: AppIdentity) -> AppLimit? {
        settings.appLimits.first { $0.appID == app.id }
    }

    public func dataLimitStatus(for app: AppIdentity) -> DataLimitStatus? {
        _ = trafficRevision
        guard let limit = appLimit(for: app) else { return nil }
        return DataLimits.statuses([limit], ledger: ledger, warningPercent: settings.dataLimitWarningPercent, now: clock()).first
    }

    var dataUsedToday: UInt64 {
        _ = trafficRevision
        return DataLimits.usedByAll(in: ledger, now: clock())
    }

    public func updateLimit(for app: AppIdentity, _ change: (inout AppLimit) -> Void) {
        let before = settings
        if damagedSettings.ofFilter.contains("appLimits") { heldSettingKeys.remove(StoreKey.appSettings) }
        updateSettings { settings in
            var limit = settings.appLimits.first { $0.appID == app.id } ?? AppLimit(appID: app.id, app: app.ref())
            change(&limit)
            settings.appLimits.removeAll { $0.appID == app.id }
            if !limit.isEmpty { settings.appLimits.append(limit) }
        }
        noteSetAnew(from: before)
        refreshDataLimits(now: clock())
    }

    public func liftDataLimitToday(_ app: AppIdentity) {
        let today = DataLimits.dayStart(clock())
        updateLimit(for: app) { $0.liftedDay = today }
    }

    func refreshDataLimits(now: Date) {
        let limits = settings.appLimits
        guard !limits.isEmpty || !dataLimitedApps.isEmpty || !dataLimitSeen.isEmpty else { return }
        let statuses = DataLimits.statuses(limits, ledger: ledger, warningPercent: settings.dataLimitWarningPercent, now: now)
        let today = DataLimits.dayStart(now)
        var raised: [SecurityAlert] = []
        var seen: [String: (day: Int, level: DataLimitLevel)] = [:]
        for status in statuses {
            seen[status.id] = (today, status.level)
            let before = dataLimitSeen[status.id].flatMap { $0.day == today ? $0.level : nil } ?? .ok
            guard status.level != before, let alert = dataUseAlert(status, now: now) else { continue }
            raised.append(alert)
        }
        dataLimitSeen = seen
        for alert in raised { raiseSticky(alert, keepFirstDate: false) }
        if dataLimitSeeded, !raised.isEmpty { notifyThreats(raised, anySeverity: true) }
        dataLimitSeeded = true
        let blocked = DataLimits.overLimit(limits, ledger: ledger, now: now)
        guard blocked != dataLimitedApps else { return }
        dataLimitedApps = blocked
        pushConfiguration()
    }

    private func dataUseAlert(_ status: DataLimitStatus, now: Date) -> SecurityAlert? {
        let name = status.limit.app.name
        let cap = Formatting.bytes(status.limit.dailyBytes ?? 0)
        let used = Formatting.bytes(status.used)
        let message: String
        switch status.level {
        case .warning:
            message = stored("\(name) used \(used) of its daily limit of \(cap) (\(Int(status.fraction * 100)) percent)")
        case .reached:
            message = stored("\(name) reached its daily data limit of \(cap): new connections are blocked until midnight")
        case .ok, .lifted:
            return nil
        }
        return SecurityAlert(kind: .dataUse, severity: .warning, message: message, entity: "app:\(name)", appNames: [name], occurredAt: now)
    }
}
