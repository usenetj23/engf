import SwiftUI
import AppKit
import ENGFCore


extension OperatingMode {
    var tint: Color {
        switch self { case .alert: Theme.accent; case .silentAllow: Theme.allowed; case .silentDeny: Theme.denied }
    }
}

struct PanelBackground: ViewModifier {
    let height: CGFloat

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: Theme.Radius.panel, style: .continuous)
        content
            .padding(.horizontal, 10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(height: height)
            .background(.fill.quaternary, in: shape)
            .contentShape(shape)
    }
}

extension View {
    func panelBackground(height: CGFloat) -> some View { modifier(PanelBackground(height: height)) }
}

func symbolTile(_ name: String, color: Color) -> some View {
    Image(systemName: name)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(color)
        .frame(width: 28, height: 28)
        .background(color.opacity(0.14), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .accessibilityHidden(true)
}


struct MenuBarHeader: View {
    @Environment(AppModel.self) private var model

    private var detail: String? {
        switch model.status {
        case .unavailable: "eNGF can’t filter connections right now. Your rules are saved and apply once the filter is available."
        case .monitoringOnly: "Connections are observed and logged, but none are blocked or asked about."
        case .off: "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        case .active: model.filterEnabled ? nil : "Connections are not being filtered. Rules are kept and apply again when you turn the filter back on."
        }
    }

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            Group {
                if model.isSettingsLocked {
                    Button { model.unlockSettings() } label: { modeLabel }
                } else {
                    Menu {
                        Picker("Operating mode", selection: Binding(get: { model.mode }, set: { model.setMode($0, by: .user) })) {
                            ForEach(OperatingMode.allCases) { Label($0.title, systemImage: $0.symbolName).tag($0) }
                        }
                        .pickerStyle(.inline)
                    } label: {
                        modeLabel
                    }
                }
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)
            .help(model.isSettingsLocked ? "Settings are locked. Click to unlock them." : detail ?? model.mode.summary)
            .accessibilityLabel("Operating mode")
            .accessibilityValue("\(model.mode.title), \(model.menuBarStatusText)")

            Toggle(isOn: Binding(get: { model.filterEnabled }, set: { on in
                if model.isSettingsLocked && !on { model.unlockSettings() } else { model.setFilterEnabled(on, by: .user) }
            })) {
                Image(systemName: "power")
                    .font(.system(size: 18, weight: .semibold))
                    .frame(width: 34, height: MenuBarMetrics.header - 16)
            }
            .toggleStyle(.button)
            .controlSize(.large)
            .help(model.isSettingsLocked && model.filterEnabled ? "Settings are locked. Click to unlock them."
                : model.filterEnabled ? "Turn the network filter off" : "Turn the network filter on")
            .accessibilityLabel("Network filter")
        }
        .frame(height: MenuBarMetrics.header)
    }

    private var modeLabel: some View {
        HStack(spacing: 10) {
            symbolTile(model.mode.symbolName, color: model.mode.tint)
            VStack(alignment: .leading, spacing: 0) {
                Text(model.mode.title).font(.callout.weight(.semibold)).lineLimit(1)
                Text(model.menuBarStatusText)
                    .font(.caption).foregroundStyle(.secondary)
                    .lineLimit(2, reservesSpace: true)
            }
            if model.isSettingsLocked {
                Spacer(minLength: 0)
                Image(systemName: "lock.fill").font(.caption).foregroundStyle(.secondary).accessibilityLabel("Settings are locked")
            }
        }
        .panelBackground(height: MenuBarMetrics.header)
    }
}


struct MenuBarRecentlyDenied: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            deniedMenu
            if !model.temporaryDecisions.isEmpty { temporaryMenu }
            if !model.pendingAlerts.isEmpty { waitingButton }
        }
    }

    private var temporaryMenu: some View {
        let running = model.temporaryDecisions
        return Menu {
            Section("Cancel") {
                ForEach(running) { rule in
                    Button("\(model.ruleSentence(rule)) (\(rule.lifetime.timeLeft(at: model.clock()) ?? "until logout"))") {
                        model.deleteRule(rule.id)
                    }
                }
            }
        } label: {
            Label("\(running.count)", systemImage: "timer")
                .font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).fixedSize()
                .panelBackground(height: MenuBarMetrics.denied)
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .help("Temporary decisions, with the time they have left")
        .accessibilityLabel("Temporary decisions")
        .accessibilityValue("\(running.count)")
    }

    private var waitingButton: some View {
        Button { model.showPendingAlerts() } label: {
            Label("\(model.pendingAlerts.count) waiting", systemImage: "bell.badge")
                .font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).fixedSize()
                .panelBackground(height: MenuBarMetrics.denied)
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .help("Show the connections waiting for your decision")
    }

    @ViewBuilder private var deniedMenu: some View {
        let denied = model.recentlyDenied(limit: 5)
        Menu {
            ForEach(denied) { connection in
                Menu("\(connection.app.name) to \(connection.endpoint.displayHost)") {
                    ForEach(TemporarySpan.allCases, id: \.self) { span in
                        Button("Allow \(span.title)") { model.decideTemporarily(.allow, for: connection, span) }
                    }
                    Button("Allow with a Rule…") { model.presentNewRuleEditor(for: connection) }
                }
            }
            if !denied.isEmpty { Divider() }
            Button("What Was Blocked…") { model.openWindow(id: AppModel.whatWasBlockedWindowID) }
            Button("Show All Denied") { model.showDeniedInMonitor() }
                .disabled(denied.isEmpty)
        } label: {
            HStack(spacing: 10) {
                Text("\(model.deniedCount(last: 300))")
                    .font(.callout.weight(.semibold)).tabularNumbers()
                    .frame(minWidth: 28, minHeight: 24)
                    .background(.fill.tertiary, in: Capsule())
                Text("Recently Denied").font(.callout.weight(.semibold))
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            }
            .panelBackground(height: MenuBarMetrics.denied)
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(.plain)
        .accessibilityLabel("Recently denied")
        .accessibilityValue("\(model.deniedCount(last: 300)) in the last 5 minutes")
    }
}


enum DNSEncryption: String {
    case on = "On"
    case localOnly = "Local only"
    case off = "Off"
    case bypassed = "Bypassed"
    case network = "Network DNS"
    case backup = "Backup server"
    case failing = "Not answering"

    init(enabled: Bool, upstream: String, resolverRunning: Bool, proxyActive: Bool, bypassed: Bool = false, networkDNS: Bool = false,
         health: DNSUpstreamHealth = .healthy) {
        if enabled, networkDNS { self = .network; return }
        if enabled, proxyActive, bypassed { self = .bypassed; return }
        if enabled, proxyActive, case .noneAnswers = health { self = .failing; return }
        if enabled, proxyActive, case .usingBackup = health { self = .backup; return }
        let upstreams = DNSUpstreamSet.parse(upstream).set?.upstreams ?? []
        let encrypted = !upstreams.isEmpty && upstreams.allSatisfy { if case .plain = $0.kind { false } else { true } }
        guard enabled, encrypted, resolverRunning || proxyActive else { self = .off; return }
        self = proxyActive ? .on : .localOnly
    }
}

extension AppModel {
    var dnsEncryption: DNSEncryption {
        DNSEncryption(enabled: settings.dnsProtectionEnabled, upstream: settings.dnsUpstreamURL,
                      resolverRunning: dnsResolverRunning, proxyActive: dnsProxyState == .active, bypassed: dnsBypassed,
                      networkDNS: networkDNSUntil != nil, health: dnsUpstreamHealth)
    }
}

struct MenuBarFigureContent {
    var symbol: String
    var tint: Color
    var title: String
    var value: String
    var detail: String?
    var help: String
    var series: [Double] = []
    var parts: [Double] = []
    var open: @MainActor () -> Void
}

extension AppModel {
    func figureContent(_ figure: MenuBarFigure) -> MenuBarFigureContent {
        let day = trafficSeries(for: .h24)
        switch figure {
        case .denied:
            let denied = day.reduce(0) { $0 + $1.denied }
            return MenuBarFigureContent(symbol: "nosign", tint: Theme.denied, title: figure.title, value: Formatting.count(denied), detail: nil,
                                        help: "Connections denied in the last 24 hours", series: day.map { Double($0.denied) }) { [self] in showDeniedInMonitor() }
        case .allowed:
            let allowed = day.reduce(0) { $0 + max(0, $1.connections - $1.denied) }
            return MenuBarFigureContent(symbol: "checkmark.shield", tint: Theme.allowed, title: figure.title, value: Formatting.count(allowed), detail: nil,
                                        help: "Connections allowed in the last 24 hours",
                                        series: day.map { Double(max(0, $0.connections - $0.denied)) }) { [self] in navigate(to: .networkMonitor) }
        case .traffic:
            let sent = day.reduce(UInt64(0)) { $0 &+ $1.bytesOut }
            let received = day.reduce(UInt64(0)) { $0 &+ $1.bytesIn }
            return MenuBarFigureContent(symbol: "chart.bar.fill", tint: Theme.accent, title: figure.title, value: "\(Formatting.bytes(sent)) up",
                                        detail: "\(Formatting.bytes(received)) down", help: "Traffic in the last 24 hours",
                                        parts: [Double(sent), Double(received)]) { [self] in navigate(to: .traffic) }
        case .sent:
            return MenuBarFigureContent(symbol: "arrow.up", tint: Theme.outgoing, title: figure.title,
                                        value: Formatting.bytes(day.reduce(UInt64(0)) { $0 &+ $1.bytesOut }), detail: nil,
                                        help: "Data sent in the last 24 hours", series: day.map { Double($0.bytesOut) }) { [self] in navigate(to: .traffic) }
        case .received:
            return MenuBarFigureContent(symbol: "arrow.down", tint: Theme.incoming, title: figure.title,
                                        value: Formatting.bytes(day.reduce(UInt64(0)) { $0 &+ $1.bytesIn }), detail: nil,
                                        help: "Data received in the last 24 hours", series: day.map { Double($0.bytesIn) }) { [self] in navigate(to: .traffic) }
        case .rate, .gauges:
            return MenuBarFigureContent(symbol: "speedometer", tint: Theme.accent, title: figure.title, value: "\(Formatting.rate(liveOutRate)) up",
                                        detail: "\(Formatting.rate(liveInRate)) down", help: "The current upload and download speed",
                                        series: trafficSeries(for: .m5).map { Double($0.bytesIn) + Double($0.bytesOut) }) { [self] in navigate(to: .networkMonitor) }
        case .connections:
            return MenuBarFigureContent(symbol: "point.3.connected.trianglepath.dotted", tint: Theme.accent, title: figure.title,
                                        value: Formatting.count(connections.filter(\.isLive).count), detail: nil,
                                        help: "Connections open now") { [self] in navigate(to: .networkMonitor) }
        case .rules:
            return MenuBarFigureContent(symbol: "list.bullet.rectangle", tint: Theme.accent, title: figure.title,
                                        value: Formatting.count(rules.filter(\.isEnabled).count), detail: nil,
                                        help: "Rules that are turned on") { [self] in navigate(to: .rules) }
        case .dnsEncryption:
            let state = dnsEncryption
            return MenuBarFigureContent(symbol: "lock.shield", tint: state == .off ? Color.secondary : state == .on || state == .localOnly ? Theme.allowed : Theme.attention,
                                        title: figure.title, value: state.rawValue, detail: nil,
                                        help: "Whether DNS lookups are encrypted") { [self] in openSettingsWindow() }
        }
    }
}


struct MenuBarSwitches: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        HStack(spacing: MenuBarMetrics.spacing) {
            profileTile
            hostsTile
        }
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .buttonStyle(.plain)
        .frame(height: MenuBarMetrics.tile)
    }

    private var profileTile: some View {
        Menu {
            Picker("Profile", selection: Binding<UUID?>(get: { model.activeProfileID }, set: { if let id = $0 { model.switchProfile(id, by: .user) } })) {
                ForEach(model.profiles.filter { model.isHere($0.machineID) }) { profile in
                    Label(profile.name, systemImage: profile.symbolName).tag(Optional(profile.id))
                }
            }
            .pickerStyle(.inline)
            Divider()
            Button("Edit Profiles…") { model.navigate(to: .profiles) }
        } label: {
            label("Profile", value: model.activeProfile?.name ?? "None",
                  symbol: model.activeProfile?.symbolName ?? "person.crop.circle",
                  color: model.activeProfile == nil ? .secondary : Theme.accent)
        }
    }

    private var hostsTile: some View {
        let active = model.activeHostsProfile
        let applied = model.hostsAreApplied
        return Menu {
            ForEach(model.hostsProfiles) { profile in
                Toggle(profile.name, isOn: Binding(get: { profile.isEnabled },
                                                   set: { on in Task { await model.switchHostsProfile(profile.id, on) } }))
                    .disabled(model.isSettingsLocked)
            }
            if !model.hostsProfiles.isEmpty { Divider() }
            Button("Flush DNS") { Task { await model.flushDNS() } }
            Button("Edit Hosts Files…") { model.navigate(to: .hosts) }
        } label: {
            label("Hosts File", value: active.map { applied ? $0.name : "Not applied" } ?? "Off",
                  symbol: "doc.text", color: active == nil ? .secondary : applied ? Theme.allowed : Theme.attention)
        }
    }

    private func label(_ title: String, value: String, symbol: String, color: Color) -> some View {
        HStack(spacing: 8) {
            symbolTile(symbol, color: color)
            Spacer(minLength: 0)
            VStack(alignment: .trailing, spacing: 0) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(value).font(.caption.weight(.semibold))
            }
            .lineLimit(1)
        }
        .panelBackground(height: MenuBarMetrics.tile)
    }
}


struct MenuBarFooter: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var isDetached = false

    var body: some View {
        HStack(spacing: 6) {
            if isDetached { name } else {
                name.contentShape(Rectangle())
                    .gesture(DragGesture(minimumDistance: 20).onEnded { _ in detach() })
                    .help("Drag to detach this panel into a window that stays on top")
            }
            Spacer(minLength: 0)
            button("Edit widgets", "square.grid.2x2") { model.isEditingWidgets = true }
                .disabled(model.isSettingsLocked)
            button(Route.networkMonitor.title, Route.networkMonitor.symbolName) { model.navigate(to: .networkMonitor) }
            button(Route.rules.title, Route.rules.symbolName) { model.navigate(to: .rules) }
            if !isDetached {
                button("Detach this panel into a window that stays on top", "pip.exit") { detach() }
            }
            pauseControl
            lockdownButton
            settingsMenu
        }
        .buttonStyle(.borderless)
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .padding(.horizontal, 4)
        .frame(height: MenuBarMetrics.footer)
    }

    private var name: some View { Text("eNGF").font(.callout.weight(.semibold)).foregroundStyle(.secondary) }

    private func detach() {
        model.openWindow(id: AppModel.detachedPanelWindowID)
        dismiss()
    }

    private func icon(_ symbol: String, color: Color = .secondary) -> some View {
        Image(systemName: symbol).font(.system(size: 15)).foregroundStyle(color).frame(width: 28, height: 26)
    }

    private func button(_ title: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { icon(symbol) }
            .help(title)
            .accessibilityLabel(title)
    }

    @ViewBuilder private var pauseControl: some View {
        if model.pause != nil {
            Button { model.resumeProtection() } label: { icon("play.fill", color: Theme.attention) }
                .help("Resume protection now")
                .accessibilityLabel("Resume protection")
        } else {
            Menu { PauseMenuItems() } label: { icon("pause") }
                .fixedSize()
                .disabled(!model.canPauseProtection || model.isSettingsLocked)
                .help(model.canPauseProtection ? "Allow every connection for a while" : "Turn the network filter on to pause it")
                .accessibilityLabel("Pause protection")
        }
    }

    private var lockdownButton: some View {
        Button { model.setLockdown(!model.lockdown, by: .user) } label: {
            icon(model.lockdown ? "lock.fill" : "lock.open", color: model.lockdown ? Theme.denied : .secondary)
        }
        .disabled(model.isSettingsLocked && model.lockdown)
        .help(model.lockdown ? "Lift lockdown: only Allow rules pass right now"
                             : "Lockdown: cut every connection except Allow rules and the local network")
        .accessibilityLabel(model.lockdown ? "Lift lockdown" : "Start lockdown")
    }

    private var settingsMenu: some View {
        Menu {
            Button("Settings…") { model.openSettingsWindow() }
                .keyboardShortcut(",", modifiers: .command)
            ReportProblemMenu(model: model)
            Divider()
            Button("Quit eNGF") { model.quit() }
                .keyboardShortcut("q", modifiers: .command)
        } label: {
            icon("gearshape")
        }
        .fixedSize()
        .help("Settings, report a problem and quit")
        .accessibilityLabel("Settings, report a problem and quit")
    }
}
