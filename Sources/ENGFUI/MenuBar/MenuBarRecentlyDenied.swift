import SwiftUI
import ENGFCore

struct MenuBarRecentlyDenied: View {
    @Environment(AppModel.self) private var model

    private static let window: TimeInterval = 300

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            deniedTile
            if !model.temporaryDecisions.isEmpty { temporaryTile }
            if !model.pendingAlerts.isEmpty { waitingTile }
        }
    }


    private var deniedTile: some View {
        let recent = model.recentlyDenied(limit: 5)
        let count = model.deniedCount(last: Self.window)
        return Menu {
            ForEach(recent) { connection in
                Menu(tr("\(connection.app.name) to \(connection.endpoint.displayHost)")) { allowItems(for: connection) }
            }
            if !recent.isEmpty { Divider() }
            Button(tr("What Was Blocked…")) { model.openWindow(id: AppModel.whatWasBlockedWindowID) }
            Button(tr("Show All Denied")) { model.showDeniedInMonitor() }.disabled(recent.isEmpty)
        } label: {
            deniedLabel(count: count, isEmpty: recent.isEmpty)
        }
        .panelTileControls()
        .accessibilityLabel(tr("Recently denied"))
        .accessibilityValue(tr("\(count) in the last 5 minutes"))
    }

    @ViewBuilder private func allowItems(for connection: Connection) -> some View {
        if connection.isDenied {
            ForEach(TemporarySpan.allCases, id: \.self) { span in
                Button(tr("Allow \(span.title)##span")) { model.decideTemporarily(.allow, for: connection, span) }
            }
            Button(tr("Allow with a Rule…")) { model.presentNewRuleEditor(for: connection) }
        } else {
            Text(tr("Allowed now"))
        }
    }

    private func deniedLabel(count: Int, isEmpty: Bool) -> some View {
        HStack(spacing: Theme.Spacing.panel) {
            SymbolTile(symbol: "nosign", color: isEmpty ? .secondary : Theme.denied)
            Text(tr("Recently Denied")).font(.callout.weight(.semibold))
            Spacer(minLength: 0)
            Text(Formatting.count(count)).font(.callout.weight(.semibold)).tabularNumbers()
            Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
        }
        .panelBackground(height: MenuBarMetrics.denied)
    }


    private var temporaryTile: some View {
        let running = model.temporaryDecisions
        return Menu {
            Section(tr("Cancel")) {
                ForEach(running) { rule in
                    Button(tr("\(model.ruleSentence(rule)) (\(rule.lifetime.timeLeft(at: model.clock()) ?? tr("until logout")))")) {
                        model.deleteRule(rule.id)
                    }
                    .disabled(model.isSettingsLocked)
                }
            }
        } label: {
            compactLabel("\(running.count)", symbol: "timer")
        }
        .panelTileControls()
        .fixedSize(horizontal: true, vertical: false)
        .help(tr("Temporary decisions, with the time they have left"))
        .accessibilityLabel(tr("Temporary decisions"))
        .accessibilityValue(Formatting.count(running.count))
    }

    private var waitingTile: some View {
        Button { model.showPendingAlerts() } label: {
            compactLabel(tr("\(model.pendingAlerts.count) waiting"), symbol: "bell.badge")
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .help(tr("Show the connections waiting for your decision"))
    }

    private func compactLabel(_ text: String, symbol: String) -> some View {
        Label(text, systemImage: symbol)
            .font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).fixedSize()
            .panelBackground(height: MenuBarMetrics.denied)
    }
}
