import SwiftUI
import ENGFCore

struct TrackerFigures: View {
    let connections: Int
    let blocked: Int

    var body: some View {
        LabeledContent(tr("Connections"), value: Formatting.count(connections))
            .tabularNumbers()
        LabeledContent(tr("Blocked"), value: Formatting.count(blocked))
            .tabularNumbers()
    }
}

struct TrackerContactRow: View {
    @Environment(AppModel.self) private var model
    let contact: TrackerContact

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(contact.host)
                    .font(.egMonoSmall)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                description
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: Theme.Spacing.s)
            verdicts
                .font(.caption)
                .tabularNumbers()
        }
        .accessibilityElement(children: .combine)
        .contextMenu {
            Button(tr("Show in Network Monitor")) { model.navigate(to: .networkMonitor, search: contact.host) }
            Button(tr("Copy Host Name")) {
                let board = NSPasteboard.general
                board.clearContents()
                board.setString(contact.host, forType: .string)
            }
        }
    }

    private var description: some View {
        let tracker = contact.tracker
        return HStack(spacing: Theme.Spacing.xs) {
            Text(tracker.name + ", " + tracker.category.title)
            if tracker.isNeeded {
                TagLabel(tr("Needed"), tone: .info)
                    .help(tr("Apps need this service to work for you, so eNGF reports it and never blocks it."))
            } else if !tracker.isListed(contact.domain) {
                TagLabel(tr("Not on list"), tone: .neutral)
                    .help(tr("This domain also serves \(tracker.company)’s own sign-in or website, so Known Trackers leaves it alone. Turning on “Block this app’s trackers” still blocks it for this app."))
            }
        }
    }

    private var verdicts: some View {
        VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
            if contact.allowed > 0 {
                Text(tr("\(contact.allowed) allowed"))
                    .foregroundStyle(Theme.allowed)
            }
            if contact.blocked > 0 {
                Text(tr("\(contact.blocked) blocked"))
                    .foregroundStyle(Theme.denied)
            }
        }
    }
}

struct TrackerListStatus: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if !model.isTrackerListBlocking {
            Card(padding: Theme.Spacing.m) {
                HStack(spacing: Theme.Spacing.m) {
                    Image(systemName: "shield.slash")
                        .font(.title3)
                        .foregroundStyle(Theme.attention)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(tr("Known Trackers is off"))
                            .fontWeight(.semibold)
                        Text(tr("Trackers are allowed unless a rule or another blocklist blocks them."))
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: Theme.Spacing.s)
                    Button(tr("Turn On")) { model.setTrackerListEnabled(true) }
                }
            }
            .accessibilityElement(children: .combine)
        }
    }
}

struct TrackerBlockSwitch: View {
    static var title: String { tr("Block this app’s trackers") }

    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        let state = model.trackerBlocking(for: app)
        Toggle(Self.title, isOn: Binding { state.isOn } set: { model.setTrackersBlocked($0, for: app) })
            .toggleStyle(.switch)
            .disabled(state.blockable == 0)
            .help(Self.help(state, app))
    }

    static func help(_ state: TrackerBlocking, _ app: AppIdentity) -> String {
        if state.blockable == 0 { return tr("\(app.name) contacted only trackers that apps need.") }
        switch state.blocked {
        case state.blockable: return tr("\(app.name) can’t reach its trackers. Turn off to remove the rules.")
        case 0: return tr("Adds a rule that denies each tracker \(app.name) contacted.")
        default: return tr("\(state.blocked) of \(state.blockable) tracker domains are blocked. Turn on to block the rest.")
        }
    }
}
