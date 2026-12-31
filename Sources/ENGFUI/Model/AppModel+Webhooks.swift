import Foundation
import ENGFCore

extension AppModel {
    func dispatchWebhooks(for alerts: [SecurityAlert], now: Date, anySeverity: Bool = false) {
        let url = settings.webhookURL
        guard WebhookDispatcher.target(for: url) != nil else { return }
        let criticals = alerts.filter { anySeverity || $0.severity == .critical }
        guard !criticals.isEmpty else { return }

        webhookLastDispatch = webhookLastDispatch.filter { Due.isRecent($0.value, within: 3600, now: now) }

        for alert in criticals {
            let key = "\(alert.kind.rawValue)|\(alert.entity)"
            if let last = webhookLastDispatch[key], Due.isRecent(last, within: 600, now: now) { continue }
            webhookLastDispatch[key] = now

            let apps = alert.appNames.isEmpty ? "" : " (\(alert.appNames.joined(separator: ", ")))"
            let message = WebhookMessage(
                title: Localization.inEnglish { alert.kind.title },
                body: alert.message + apps,
                severity: Localization.inEnglish { alert.severity.title },
                entity: alert.entity,
                occurredAt: alert.occurredAt,
                techniques: alert.kind.attackTechniques.map(\.id))

            let dispatcher = webhookDispatcher
            let chatID = settings.webhookTelegramChatID
            Task.detached(priority: .utility) {
                dispatcher.deliver(message, to: url, telegramChatID: chatID)
            }
        }
    }
}