import UserNotifications
import ENGFCore

enum NotificationAccess: Sendable, Hashable {
    case notDetermined, denied, allowed

    static func from(_ status: UNAuthorizationStatus) -> NotificationAccess {
        switch status {
        case .notDetermined: .notDetermined
        case .denied: .denied
        default: .allowed
        }
    }
}

enum SystemNotifier {
    static var actionHandler: (@MainActor (String, String) -> Void)?

    private static var isBundleBackedProcess: Bool { Bundle.main.bundleIdentifier != nil }

    static func requestAuthorizationIfNeeded() {
        guard isBundleBackedProcess else { return }
        let center = UNUserNotificationCenter.current()
        center.delegate = ActionDelegate.shared
        center.setNotificationCategories(actionCategories())
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    static func access() async -> NotificationAccess {
        guard isBundleBackedProcess else { return .notDetermined }
        return NotificationAccess.from(await UNUserNotificationCenter.current().notificationSettings().authorizationStatus)
    }

    static func requestAccess() async {
        guard isBundleBackedProcess else { return }
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
    }

    private static func actionCategories() -> Set<UNNotificationCategory> {
        let openApp = UNNotificationAction(identifier: "open", title: tr("Open eNGF"), options: [.foreground])
        let manageRules = UNNotificationAction(identifier: "manageRules", title: tr("Manage Rules"), options: [.foreground])
        let reviewDevice = UNNotificationAction(identifier: "reviewDevices", title: tr("Review Device"), options: [.foreground])
        return [
            UNNotificationCategory(identifier: "prompt", actions: [openApp], intentIdentifiers: []),
            UNNotificationCategory(identifier: "threat", actions: [manageRules], intentIdentifiers: []),
            UNNotificationCategory(identifier: "device", actions: [reviewDevice], intentIdentifiers: []),
        ]
    }

    static func post(title: String, body: String, category: String) {
        guard isBundleBackedProcess else { return }
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.categoryIdentifier = category
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request, withCompletionHandler: nil)
    }
}

private final class ActionDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = ActionDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter,
                                didReceive response: UNNotificationResponse,
                                withCompletionHandler completionHandler: @escaping () -> Void) {
        let category = response.notification.request.content.categoryIdentifier
        let action = response.actionIdentifier
        Task { @MainActor in
            SystemNotifier.actionHandler?(category, action)
        }
        completionHandler()
    }
}

extension AppModel {

    func notifyPrompt(_ alert: PendingAlert) {
        guard settings.notificationsEnabled, settings.notifyOnPrompts else { return }
        SystemNotifier.post(title: tr("eNGF needs your answer"),
                            body: tr("\(alert.app.name) wants to reach \(alert.endpoint.displayHost)."),
                            category: "prompt")
    }

    func notifyThreats(_ alerts: [SecurityAlert], anySeverity: Bool = false) {
        guard settings.notificationsEnabled, settings.notifyOnThreats else { return }
        let serious = alerts.filter { anySeverity || $0.severity == .critical }
        guard let first = serious.first else { return }
        let body = serious.count > 1
            ? tr("\(shown(first.message)), and \(serious.count - 1) more findings.")
            : shown(first.message)
        SystemNotifier.post(title: tr("eNGF security finding"), body: body, category: "threat")
    }

    func notifyNewDevice(_ label: String, address: String) {
        guard settings.notificationsEnabled, settings.notifyOnDevices else { return }
        SystemNotifier.post(title: tr("New device on your network"),
                            body: tr("\(label) (\(address)) just appeared. Review it in LAN devices."),
                            category: "device")
    }
}