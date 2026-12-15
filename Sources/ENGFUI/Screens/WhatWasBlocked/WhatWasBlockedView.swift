import SwiftUI
import ENGFCore

extension AppModel {
    public static let whatWasBlockedWindowID = "what-was-blocked"

    var canPauseProtection: Bool { status.isFiltering && filterEnabled }
}

public struct WhatWasBlockedView: View {
    @Environment(AppModel.self) private var model
    @State private var lastAllowAll: [UUID] = []
    @State private var scope = Scope.all
    @State private var search = ""

    private enum Scope: Hashable { case all, browsers }

    private func narrowed(_ blocked: [Connection]) -> [Connection] {
        AppModel.narrowing(blocked, browsersOnly: scope == .browsers, matching: search)
    }

    public init() {}

    private struct AppGroup: Identifiable {
        let app: AppIdentity
        let connections: [Connection]
        var id: String { app.id }
    }

    private func groups(of blocked: [Connection]) -> [AppGroup] {
        var order: [String] = []
        var byApp: [String: [Connection]] = [:]
        for c in blocked {
            if byApp[c.app.id] == nil { order.append(c.app.id) }
            byApp[c.app.id, default: []].append(c)
        }
        return order.compactMap { id in byApp[id].map { AppGroup(app: $0[0].app, connections: $0) } }
    }

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        TimelineView(.everyMinute) { context in
            let everything = model.recentlyBlocked()
            let blocked = narrowed(everything)
            VStack(spacing: 0) {
                header(blocked)
                notices
                if !everything.isEmpty { filters }
                Divider()
                if everything.isEmpty {
                    ContentUnavailableView("Nothing was blocked in the last hour", systemImage: "checkmark.shield",
                                           description: Text("Connections eNGF denies show up here."))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if blocked.isEmpty {
                    ContentUnavailableView.search
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    list(groups(of: blocked), now: context.date)
                }
                Divider()
                pauseBar
            }
        }
        .frame(minWidth: 520, idealWidth: 600, minHeight: 440, idealHeight: 580)
    }


    private var filters: some View {
        HStack(spacing: Theme.Spacing.m) {
            Picker("Applications", selection: $scope) {
                Text("All").tag(Scope.all)
                Text("Browsers").tag(Scope.browsers)
            }
            .pickerStyle(.segmented).labelsHidden().fixedSize()
            TextField("Site or application", text: $search).textFieldStyle(.roundedBorder)
        }
        .padding(.horizontal, Theme.Spacing.l)
        .padding(.bottom, Theme.Spacing.m)
    }

    private func header(_ blocked: [Connection]) -> some View {
        HStack(alignment: .center, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text("What Was Blocked").font(.title2.weight(.semibold))
                Text(blocked.isEmpty ? "The last hour" : "\(blocked.count) \(blocked.count == 1 ? "connection" : "connections") in the last hour")
                    .font(.callout).foregroundStyle(.secondary).tabularNumbers()
            }
            Spacer(minLength: Theme.Spacing.m)
            if !lastAllowAll.isEmpty {
                Button("Undo") {
                    model.removeRules(lastAllowAll)
                    lastAllowAll = []
                }
                .help("Remove the rules made by Allow All")
            }
            Button("Allow All") { lastAllowAll = model.allowAllBlocked(blocked) }
                .glassButton(prominent: true)
                .disabled(blocked.isEmpty)
                .help("Allow every connection listed here")
        }
        .padding(Theme.Spacing.l)
    }

    @ViewBuilder private var notices: some View {
        let waiting = model.pendingAlerts.count
        let alertsOff = model.mode == .alert && !model.settings.showAlerts
        if waiting > 0 || alertsOff {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                if waiting > 0 {
                    HStack {
                        Label("\(waiting) \(waiting == 1 ? "connection is" : "connections are") waiting for your decision.", systemImage: "bell")
                        Spacer()
                        Button("Show Alerts") { model.showPendingAlerts() }
                    }
                }
                if alertsOff {
                    Label("Alerts are turned off, so connections without a rule are allowed.", systemImage: "bell.slash")
                }
            }
            .font(.callout).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, Theme.Spacing.l)
            .padding(.bottom, Theme.Spacing.m)
            .accessibilityElement(children: .contain)
        }
    }


    private func list(_ groups: [AppGroup], now: Date) -> some View {
        List {
            ForEach(groups) { group in
                Section {
                    ForEach(group.connections) { c in
                        BlockedRow(connection: c, now: now) { model.allowBlocked(c) }
                    }
                } header: {
                    HStack(spacing: Theme.Spacing.s) {
                        AppIconTile(app: group.app, size: 20)
                        Text(group.app.name).font(.egSectionTitle).foregroundStyle(.primary)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        }
        .listStyle(.inset)
    }


    private var pauseBar: some View {
        HStack(spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                if let pause = model.pause {
                    Text("Protection is paused").font(.callout.weight(.semibold))
                    PauseTimeLeft(pause: pause).font(.caption).foregroundStyle(.secondary)
                } else {
                    Text("Pause protection").font(.callout.weight(.semibold))
                    Text("Allow every connection for a while. They are still logged.").font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: Theme.Spacing.m)
            PauseControl()
                .menuStyle(.button).buttonStyle(.bordered).buttonBorderShape(.capsule)
        }
        .padding(Theme.Spacing.m)
        .padding(.horizontal, Theme.Spacing.xs)
    }
}

private struct BlockedRow: View {
    let connection: Connection
    let now: Date
    let allow: () -> Void
    @Environment(AppModel.self) private var model
    @State private var showsConditions = false

    private var ago: String {
        let s = Formatting.relativeTime(from: connection.lastSeen, to: now, nowLabel: "just now")
        return s == "just now" ? s : "\(s) ago"
    }

    private var portText: String {
        connection.servicePort == 0 ? connection.endpoint.transport.title : "Port \(connection.servicePort), \(connection.endpoint.transport.title)"
    }

    private func showCause() {
        if let id = connection.verdict.matchedRuleID {
            model.showRule(id)
        } else if let id = connection.verdict.matchedBlocklistID {
            model.selectedBlocklistID = id
            model.navigate(to: .blocklists)
        }
        model.windowOpener?()
    }

    var body: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(connection.endpoint.displayHost)
                    .font(.callout.weight(.medium)).lineLimit(1).truncationMode(.middle)
                Text("\(portText), \(ago)")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                Text(connection.verdict.reason)
                    .font(.caption).foregroundStyle(.secondary).lineLimit(2).fixedSize(horizontal: false, vertical: true)
                if model.aiConfigured {
                    if model.aiBusy(for: connection.id) {
                        Label("Asking the model…", systemImage: "sparkles").font(.caption).foregroundStyle(.secondary)
                    } else if let text = model.aiExplanation(for: connection.id) {
                        Text(text).font(.caption).foregroundStyle(.primary).fixedSize(horizontal: false, vertical: true)
                    } else {
                        Button("Explain with AI") { model.askAIAbout(connection: connection, id: connection.id) }
                            .buttonStyle(.link).font(.caption)
                    }
                }
            }
            Spacer(minLength: Theme.Spacing.s)
            Button("Conditions") { showsConditions = true }
                .buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
                .help("Which conditions of the rules for this connection are met")
                .popover(isPresented: $showsConditions, arrowEdge: .bottom) {
                    Form { RuleConditionsSection(connection: connection, showsEmpty: true) }
                        .formStyle(.grouped)
                        .frame(width: 380, height: 420)
                        .environment(model)
                }
            if connection.verdict.matchedRuleID != nil || connection.verdict.matchedBlocklistID != nil {
                Button("Show Why") { showCause() }
                    .buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
                    .help(connection.verdict.matchedRuleID != nil ? "Open the rule that denied it" : "Open the blocklist that denied it")
            }
            Button("Allow", action: allow)
                .buttonStyle(.bordered).buttonBorderShape(.capsule).controlSize(.small)
                .accessibilityLabel("Allow \(connection.app.name) to connect to \(connection.endpoint.displayHost)")
        }
        .padding(.vertical, Theme.Spacing.xxs)
        .accessibilityElement(children: .contain)
    }
}


struct PauseMenuItems: View {
    @Environment(AppModel.self) private var model
    var origin: ChangeOrigin = .user

    var body: some View {
        Button("15 Minutes") { model.pauseProtection(for: 900, by: origin) }
        Button("1 Hour") { model.pauseProtection(for: 3600, by: origin) }
        Button("Until Restart") { model.pauseProtection(for: nil, by: origin) }
    }
}

struct PauseControl: View {
    @Environment(AppModel.self) private var model
    var origin: ChangeOrigin = .user

    var body: some View {
        if model.pause != nil {
            Button("Resume") { model.resumeProtection() }
                .help("Resume protection now")
        } else {
            Menu("Pause") { PauseMenuItems(origin: origin) }
                .fixedSize()
                .disabled(!model.canPauseProtection || model.isSettingsLocked)
                .help(model.canPauseProtection ? "Allow every connection for a while" : "Turn the network filter on to pause it")
        }
    }
}

struct PauseTimeLeft: View {
    let pause: FilterPause

    var body: some View {
        if let until = pause.until {
            TimelineView(PauseCountdownSchedule(until: until)) { context in
                Text(Self.text(remaining: until.timeIntervalSince(context.date))).tabularNumbers()
            }
            .id(until)
        } else {
            Text("Until restart")
        }
    }

    static func text(remaining: TimeInterval) -> String {
        guard remaining > 0 else { return "Resuming" }
        guard remaining > 60 else { return "\(Int(remaining.rounded(.up))) s left" }
        let minutes = Int((remaining / 60).rounded(.up))
        guard minutes >= 60 else { return "\(minutes) min left" }
        let hours = minutes / 60, rest = minutes % 60
        return rest == 0 ? "\(hours) h left" : "\(hours) h \(rest) min left"
    }
}

private struct PauseCountdownSchedule: TimelineSchedule {
    let until: Date

    func entries(from start: Date, mode: Mode) -> some Sequence<Date> {
        let until = until
        return sequence(first: start) { previous in
            guard previous < until else { return nil }
            let remaining = until.timeIntervalSince(previous)
            let step: TimeInterval = remaining > 60 ? min(60, remaining - 60) : min(1, remaining)
            return previous.addingTimeInterval(step)
        }
    }
}
