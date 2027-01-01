import SwiftUI
import ENGFCore

struct AlertsSettings: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        Form {
            AlertDisplaySection()
            Section(tr("Unanswered Alerts")) {
                Picker(tr("A connection waits"), selection: model.setting(\.alertTimeout)) {
                    ForEach([30, 60, 120, 300, 600], id: \.self) { Text($0 < 60 ? tr("\($0) seconds") : tr("\($0 / 60) min")).tag($0) }
                }
                    .infoHelp(tr("How long the filter holds a connection while it waits for your answer."), more: tr("While an alert is open, the filter holds the connection. This is how long it waits, from 30 seconds to 10 minutes. When the time is up, the setting below decides what happens."))
                Picker(tr("Without an answer"), selection: model.setting(\.allowUnanswered)) {
                    Text(tr("Deny")).tag(false)
                    Text(tr("Allow")).tag(true)
                }
                    .infoHelp(tr("What happens to a connection nobody answered in time: deny it or let it through. Denying is the default. A rule set to Block unless I allow is always denied."), more: tr("Decides the fate of a connection whose alert nobody answered in time. Deny blocks it, which is the default; Allow lets it through. Allowing is less safe, because an unattended Mac then lets unknown connections out. A connection held by an Ask rule set to Block unless I allow is denied either way: only your own Allow lets it through."))
            }
            .settingsAnchor("Unanswered Alerts")
            NewApplicationsSection()
            QuickDecisionsSection()
            notificationSection
            webhookSection
            AlertFeedbackSection()
        }
        .formStyle(.grouped)
    }

    private var notificationSection: some View {
        Section {
            Toggle(tr("Notify through Notification Center"), isOn: model.setting(\.notificationsEnabled))
                .infoHelp(tr("Turn system notifications on or off. The choices below apply only while it is on. Needs notification permission in System Settings."), more: tr("Master switch for notifications through Notification Center. The choices below apply only while it is on. macOS must also allow notifications for eNGF, which you can check on the Permissions tab."))
            Toggle(tr("Waiting connection prompts"), isOn: model.setting(\.notifyOnPrompts))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when a connection waits for your answer."), more: tr("Sends a notification when a connection is held for your answer. Applies only while Notification Center notifications are on."))
            Toggle(tr("Critical security findings"), isOn: model.setting(\.notifyOnThreats))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify on new high and critical security findings."), more: tr("Sends a notification for each new security finding rated high or critical. Applies only while Notification Center notifications are on."))
            Toggle(tr("New devices on the local network"), isOn: model.setting(\.notifyOnDevices))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when a new device appears on the local network."), more: tr("Sends a notification when a device not seen before appears on the local network. Applies only while Notification Center notifications are on."))
            Toggle(tr("Profile switched by itself"), isOn: model.setting(\.notifyOnProfileSwitch))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when a network or a schedule switches the profile."), more: tr("Sends a notification when the active profile changes without you choosing it, because a network or a schedule matched. Applies only while Notification Center notifications are on."))
            Toggle(tr("Changes waiting from another Mac"), isOn: model.setting(\.notifyOnSyncOffers))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when another Mac's sync file has something to review."), more: tr("Sends a notification when a sync folder holds changes from another Mac that wait for your review. Nothing is applied until you review it. Applies only while Notification Center notifications are on."))
            Toggle(tr("Alerts answered by timeout"), isOn: model.setting(\.notifyOnTimeouts))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when a connection was answered because nobody did in time."), more: tr("Sends a notification when a held connection was decided by the timeout instead of by you. Applies only while Notification Center notifications are on."))
            Toggle(tr("Blocklist update failures"), isOn: model.setting(\.notifyOnListFailures))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when a subscribed blocklist stops updating."), more: tr("Sends a notification when a blocklist you subscribed to cannot be updated. Applies only while Notification Center notifications are on."))
            Toggle(tr("Connections decided in a silent mode"), isOn: model.setting(\.notifyOnSilentDecisions))
                .disabled(!model.settings.notificationsEnabled)
                .infoHelp(tr("Notify when Silent Allow or Silent Deny decides for an application. Off by default."), more: tr("Sends a notification when Silent Allow or Silent Deny decides a connection for an application. This can be frequent, so it is off by default. Applies only while Notification Center notifications are on."))
        } header: {
            Text(tr("Notifications"))
        }
        .settingsAnchor("Notifications")
    }

    private var webhookSection: some View {
        Section {
            TextField(tr("Webhook URL"), text: model.setting(\.webhookURL), prompt: Text(tr("https://discord.com/api/webhooks/…")))
                .infoHelp(tr("Post the text of new critical findings to this Discord, Slack or Telegram address. Empty sends nothing. Off by default."), more: tr("New critical findings are posted as text to the address you enter. That address is a Discord, Slack or Telegram webhook. Empty sends nothing, which is the default. The text of the finding leaves this Mac for that service."))
            if WebhookDispatcher.target(for: model.settings.webhookURL) == .telegram {
                TextField(tr("Telegram chat id"), text: model.setting(\.webhookTelegramChatID), prompt: Text(tr("-1001234567890")))
                    .infoHelp(tr("The Telegram chat that receives the messages"), more: tr("Telegram needs to know which chat receives the messages. Enter the chat id here. Shown only when the webhook address is a Telegram one."))
            }
        } header: {
            Text(tr("Alert Webhook"))
        }
        .settingsAnchor("Alert Webhook")
    }
}

private struct NewApplicationsSection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let isOff = model.settings.newAppReportDays == 0
        Section(tr("New Applications")) {
            Picker(tr("Watch and report after"), selection: model.setting(\.newAppReportDays)) {
                Text(tr("Off")).tag(0)
                ForEach(NewAppLedger.days, id: \.self) { Text(NewAppWatchCard.title($0)).tag($0) }
            }
            .infoHelp(tr("Watch each new application for this long, then show in Quarantine what it did and which rules eNGF suggests."), more: tr("An application is new when it connects for the first time. eNGF notes its servers, countries, trackers and data from what it records anyway, and sends nothing. After the chosen time the report waits in Quarantine until you answer it. Software of macOS itself is left out."))
            Toggle(tr("Let new applications through while they are watched"), isOn: model.setting(\.newAppsLetThrough))
                .disabled(isOff)
                .infoHelp(tr("Allow a new application without asking until its report is ready. Off by default."), more: tr("eNGF makes an Allow rule for the application that ends by itself when the watching ends. Blocklists and rules for servers still apply. An application is asked about as usual when it has rules of its own, or when a rule that blocks or asks by country, network, protocol, developer or group could be about it, as one that also covers helpers always could. A rule that blocks or asks about everything does not stop it, unless it blocks until you allow. An unknown program can send data during this time, so leave it off if you want to be asked."))
            Toggle(tr("Block an application until its report is answered"), isOn: model.setting(\.newAppsHeld))
                .disabled(isOff)
                .infoHelp(tr("When the time is over, block the application until you answer its report. Off by default."), more: tr("eNGF makes a Deny rule for the application when its report is ready and removes it when you answer the report or remove the application from Quarantine. Connections already open then go on until they end. If eNGF is closed at that time, the rule is made when it opens. The rules are in the group New Applications, which eNGF turns on again in every profile with each new one, when it starts and after Undo."))
        }
        .settingsAnchor("New Applications")
    }
}

private struct AlertDisplaySection: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let alertsOff = !model.settings.showAlerts
        Section {
            Toggle(tr("Show an alert for new connections"), isOn: model.setting(\.showAlerts))
                .infoHelp(tr("Show an alert for a connection no rule decides in Alert mode. With it off, such a connection is let through once without asking."), more: tr("In Alert mode, a connection that no rule decides raises an alert asking you to allow or deny it. With this off, such a connection is let through once without asking, and the choices below do not apply."))
            Toggle(tr("Keep alerts minimized"), isOn: model.setting(\.keepAlertsMinimized)).disabled(alertsOff)
                .infoHelp(tr("New alerts wait in the bubble until you open them. Needs Show an alert on."), more: tr("New alerts stay minimized in the bubble until you open them, instead of appearing in full. Available only while alerts are shown."))
            Toggle(tr("Play a sound when an alert appears"), isOn: model.setting(\.playAlertSound))
                .disabled(alertsOff)
                .infoHelp(tr("Play a sound when a new alert appears. Needs Show an alert on. Off by default."), more: tr("Plays a sound whenever a new alert appears. Available only while alerts are shown. Off by default."))
        }
    }
}

struct QuickDecisionsSection: View {
    @Environment(AppModel.self) private var model

    static func scopeTitle(_ scope: AlertDecision.ServerScope) -> String {
        switch scope {
        case .host: tr("This server")
        case .domain: tr("The whole domain")
        case .any: tr("Any server")
        case .subnet: tr("The subnet")
        case .localNetwork: tr("The local network")
        case .group: tr("A host group")
        case .within(let domain): domain
        }
    }

    private var remember: Binding<AlertDecision.Remember> {
        Binding(get: {
            let stored = model.settings.defaultAlertRemember
            return stored == .once ? .forever : stored
        }, set: { value in model.updateSettingsFromWindow { $0.defaultAlertRemember = value } })
    }

    var body: some View {
        Section(tr("Quick Decisions")) {
            Picker(tr("Allow and Deny apply to"), selection: model.setting(\.defaultAlertScope)) {
                ForEach(AlertDecision.ServerScope.defaults, id: \.self) { scope in Text(Self.scopeTitle(scope)).tag(scope) }
            }
            .infoHelp(tr("How wide the rule made by the Allow and Deny buttons of an alert is, by server."), more: tr("When you press Allow or Deny on an alert, eNGF makes a rule. This picks how wide that rule is regarding the server: one server, the whole domain, any server, the subnet, the local network or a host group."))
            Picker(tr("Allow and Deny are remembered"), selection: remember) {
                ForEach(AlertDecision.Remember.allCases.filter { $0 != .once }, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("How long the Allow and Deny buttons of an alert are remembered."), more: tr("How long the rule made by the Allow and Deny buttons stays in force before it lapses. Once is not offered here, because the quick buttons always make a lasting rule."))
        }
        .settingsAnchor("Quick Decisions")
    }
}
