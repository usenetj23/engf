import SwiftUI
import ENGFCore

nonisolated struct BlockedApp: Identifiable {
    let app: AppIdentity
    var connections: [Connection]

    var id: String { app.id }

    static func grouping(_ blocked: [Connection]) -> [BlockedApp] {
        var groups: [BlockedApp] = []
        var place: [String: Int] = [:]
        for connection in blocked {
            if let index = place[connection.app.id] {
                groups[index].connections.append(connection)
            } else {
                place[connection.app.id] = groups.count
                groups.append(BlockedApp(app: connection.app, connections: [connection]))
            }
        }
        return groups
    }
}

struct BlockedAppHeader: View {
    let app: AppIdentity

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            AppIconTile(app: app, size: 20)
            Text(app.name)
                .font(.egSectionTitle)
                .foregroundStyle(.primary)
        }
        .accessibilityElement(children: .combine)
    }
}

struct BlockedNotices: View {
    @Environment(AppModel.self) private var model

    enum Notice: Hashable {
        case waiting(Int)
        case alertsOff

        var text: String {
            switch self {
            case .waiting(1): "1 connection is waiting for your decision."
            case .waiting(let count): "\(count) connections are waiting for your decision."
            case .alertsOff: "Alerts are turned off, so connections without a rule are allowed."
            }
        }
    }

    static func notices(waiting: Int, alertsOff: Bool) -> [Notice] {
        (waiting > 0 ? [.waiting(waiting)] : []) + (alertsOff ? [.alertsOff] : [])
    }

    var body: some View {
        let notices = Self.notices(waiting: model.pendingAlerts.count, alertsOff: model.mode == .alert && !model.settings.showAlerts)
        if !notices.isEmpty {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ForEach(notices, id: \.self, content: row)
            }
            .font(.callout)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .blockedBandInset()
            .accessibilityElement(children: .contain)
        }
    }

    @ViewBuilder private func row(_ notice: Notice) -> some View {
        switch notice {
        case .waiting:
            HStack {
                Label(notice.text, systemImage: "bell")
                Spacer()
                Button("Show Alerts") { model.showPendingAlerts() }
            }
        case .alertsOff:
            Label(notice.text, systemImage: "bell.slash")
        }
    }
}

struct PauseBar: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        let pause = model.pause
        HStack(spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(pause == nil ? "Pause protection" : "Protection is paused")
                    .font(.callout.weight(.semibold))
                Group {
                    if let pause {
                        PauseTimeLeft(pause: pause)
                    } else {
                        Text("Allow every connection for a while. They are still logged.")
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Spacing.m)
            PauseControl()
                .menuStyle(.button)
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
        }
        .padding(Theme.Spacing.m)
        .padding(.horizontal, Theme.Spacing.xs)
    }
}
