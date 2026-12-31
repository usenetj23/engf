import Foundation
import AppKit
import ENGFCore

extension AppModel {
    func publishWidgetSnapshot(now: Date, inRate: Double, outRate: Double) {
        guard let publisher = widgetPublisher, isLoaded else { return }
        guard settings.widgetsEnabled else {
            if widgetFileWritten { publisher.clear(); widgetFileWritten = false }
            return
        }
        publisher.observeRate(received: inRate, sent: outRate)
        let key = [status.text, mode.rawValue, lockdown ? "1" : "0", activeProfileID?.uuidString ?? "", isContentHidden ? "1" : "0"].joined(separator: "|")
        guard publisher.wouldPublish(now: now, key: key) else { return }
        if publisher.publish(widgetSnapshot(now: now), key: key, now: now) { widgetFileWritten = true }
    }

    func widgetSnapshot(now: Date) -> WidgetSnapshot {
        let hidden = isContentHidden
        var snapshot = WidgetSnapshot(writtenAt: now, statusText: status.text, isFilterActive: status == .active, modeTitle: mode.title,
                                      lockdown: lockdown, profileName: hidden ? nil : activeProfile?.title, isContentHidden: hidden,
                                      deniedLast24h: nil)
        snapshot.actionToken = widgetActionToken
        snapshot.language = Localization.language
        guard !hidden else { return snapshot }
        snapshot.deniedLast24h = trafficSeries(for: .h24, now: now).reduce(0) { $0 + $1.denied }
        snapshot.topApps = trafficReport(range: .h24).topApps.lazy
            .filter { !self.isHidden($0.app) }
            .prefix(WidgetSnapshot.maximumApps)
            .map { WidgetSnapshot.AppUse(name: $0.app.name, bytes: $0.total) }
        snapshot.finding = openSecurityAlerts.filter { $0.severity == .critical }
            .max { $0.occurredAt < $1.occurredAt }
            .map { WidgetSnapshot.Finding(title: $0.kind.title, at: $0.occurredAt) }
        return snapshot
    }

    public func handleWidgetURL(_ url: URL) {
        guard settings.widgetsEnabled, var link = WidgetLink(url: url) else { return }
        if link == .lockdownOn, WidgetLink.token(in: url) != widgetActionToken { link = .openProtection }
        switch link {
        case .lockdownOn:
            setLockdown(true)
        case .openProtection:
            UserDefaults.standard.set(SettingsTab.protection.rawValue, forKey: "settings.tab")
            openSettingsWindow()
        case .openMonitor: navigate(to: .networkMonitor)
        case .openAlerts: navigate(to: .alerts)
        }
        if link.tightens { auditLog?.append("widget", link.rawValue) }
    }
}
