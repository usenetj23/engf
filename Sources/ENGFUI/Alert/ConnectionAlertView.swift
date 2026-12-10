import SwiftUI
import AppKit
import ENGFCore

struct ConnectionAlertView: View {
    static let cardWidth: CGFloat = decisionWidth + insightWidth + 16 + 40
    static let compactWidth: CGFloat = decisionWidth + 40
    static let backgroundOpacity = 0.86
    static let decisionWidth: CGFloat = 420
    static let insightWidth: CGFloat = 340

    @Environment(AppModel.self) private var model
    var titlebar = AlertTitlebar.standard
    var onCardSize: (CGSize) -> Void = { _ in }

    var body: some View {
        if let alert = model.currentAlert {
            AlertCard(alert: alert, settings: model.settings, titlebar: titlebar)
                .id(alert.id)
                .ignoresSafeArea()
                .fixedSize(horizontal: false, vertical: true)
                .onGeometryChange(for: CGSize.self) { $0.size } action: { onCardSize($0) }
                .frame(maxHeight: .infinity, alignment: .top)
                .background {
                    Color(nsColor: .windowBackgroundColor).opacity(ConnectionAlertView.backgroundOpacity)
                        .floatingGlass(cornerRadius: 0)
                        .ignoresSafeArea()
                }
        }
    }
}

struct AlertTitlebar: Equatable {
    var height: CGFloat
    var buttonsMaxX: CGFloat

    static let standard = AlertTitlebar(height: 32, buttonsMaxX: 69)
}

extension ConnectionAlertView {
    nonisolated static func serverScopes(for alert: PendingAlert) -> [AlertDecision.ServerScope] {
        guard let host = alert.endpoint.host else { return alert.endpoint.isAddressUnknown ? [.any] : [.host, .any] }
        if IPAddress(host) != nil { return [.host, .any] }
        return [.host, .domain, .any]
    }

    nonisolated static func initialRemember(for alert: PendingAlert, preferred: AlertDecision.Remember) -> AlertDecision.Remember {
        alert.endpoint.host == nil && alert.endpoint.isAddressUnknown ? .once : preferred
    }
}

private struct AlertCard: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let titlebar: AlertTitlebar

    @State private var serverScope: AlertDecision.ServerScope
    @State private var portScope: AlertDecision.PortScope = .one
    @State private var remember: AlertDecision.Remember
    @State private var showDetails = false
    @State private var isResolving = false
    @State private var confirmingAll: RuleAction?
    @State private var confirmingQuit: Bool?
    @State private var notes = ""
    @FocusState private var editingNotes: Bool
    @State private var parent: AppIdentity?
    @State private var keyboardArmed = false

    init(alert: PendingAlert, settings: AppSettings, titlebar: AlertTitlebar) {
        self.alert = alert
        self.titlebar = titlebar
        let options = ConnectionAlertView.serverScopes(for: alert)
        _serverScope = State(initialValue: options.contains(settings.defaultAlertScope) ? settings.defaultAlertScope : (options.first ?? .any))
        _remember = State(initialValue: ConnectionAlertView.initialRemember(for: alert, preferred: settings.defaultAlertRemember))
    }


    private var serverOptions: [(AlertDecision.ServerScope, String)] {
        let isBase = alert.endpoint.host.map { DomainName.baseDomain(of: $0) == $0 } ?? false
        return ConnectionAlertView.serverScopes(for: alert).map { scope in
            switch scope {
            case .host where isBase: (scope, "Only \(alert.endpoint.displayHost)")
            case .domain where isBase: (scope, "\(alert.endpoint.displayHost) and subdomains")
            case .host: (scope, alert.endpoint.displayHost)
            case .domain: (scope, alert.endpoint.host.map(DomainName.baseDomain(of:)) ?? alert.endpoint.displayHost)
            case .any: (scope, "Any server")
            }
        }
    }

    private var decision: AlertDecision {
        AlertDecision(action: .allow, serverScope: serverScope, portScope: portScope, remember: remember)
    }

    private func decision(_ action: RuleAction) -> AlertDecision {
        AlertDecision(action: action, serverScope: serverScope, portScope: portScope, remember: remember,
                      notes: notes.isEmpty ? nil : notes)
    }

    private var appName: String {
        parent.map { "\($0.name) via \(alert.app.helperName ?? alert.app.name)" } ?? alert.app.name
    }

    private var title: String {
        alert.direction == .incoming
            ? "\(alert.endpoint.serverTitle) wants to connect to \(alert.app.name)"
            : "\(appName) wants to connect to \(alert.endpoint.serverTitle)"
    }

    private var location: String? {
        guard model.settings.showLocations, let geo = alert.endpoint.geo else { return nil }
        return geo.longName
    }

    private var identifier: String? { alert.app.helperBundleID ?? alert.app.bundleID }


    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            header
            subject
            changedProgramWarning
            AlertWarnings(warnings: ProgramWarning.of(alert.app, host: alert.endpoint.host))
            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading, spacing: 14) {
                    detailsCard
                    if !model.alertShowsInsight { AlertSuggestionCard(alert: alert) }
                    scopeControls
                    TextField("Notes", text: $notes)
                        .textFieldStyle(.roundedBorder)
                        .focused($editingNotes)
                }
                .frame(width: ConnectionAlertView.decisionWidth)
                if model.alertShowsInsight {
                    Color.clear
                        .frame(width: ConnectionAlertView.insightWidth)
                        .overlay(alignment: .top) { AlertInsightView(alert: alert) }
                }
            }
            Divider()
            footer
        }
        .padding(.horizontal, 20).padding(.bottom, 20)
        .frame(width: model.alertShowsInsight ? ConnectionAlertView.cardWidth : ConnectionAlertView.compactWidth)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("New connection alert")
        .onAppear { if model.isSuggestion(alert), remember == .once { remember = .forever } }
        .task { await model.prepareAlertInsight(for: alert) }
        .task { parent = await Self.responsibleApp(for: alert) }
    }

    @concurrent private static func responsibleApp(for alert: PendingAlert) async -> AppIdentity? {
        guard let pid = alert.pid, let responsible = ResponsibleProcess.pid(for: pid),
              let path = AppIdentityResolver.executablePath(pid: responsible) else { return nil }
        let app = AppIdentityResolver().identity(executablePath: path)
        return app.id == alert.app.id ? nil : app
    }


    private var header: some View {
        HStack(spacing: 6) {
            ENGFAppIcon(size: 18)
            Text(model.isSuggestion(alert) ? "eNGF: already allowed (monitoring)" : "eNGF: new connection")
                .font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Spacer(minLength: 0)
            if model.pendingAlerts.count > 1 {
                HStack(spacing: 4) {
                    Button { model.showPreviousAlert() } label: { Image(systemName: "chevron.left") }
                        .help("Previous alert").accessibilityLabel("Previous alert")
                    Text("\(model.alertIndex + 1) of \(model.pendingAlerts.count)")
                        .font(.caption.weight(.semibold)).foregroundStyle(.secondary).tabularNumbers()
                        .padding(.horizontal, 4)
                    Button { model.showNextAlert() } label: { Image(systemName: "chevron.right") }
                        .help("Next alert").accessibilityLabel("Next alert")
                }
                .glassButton().buttonBorderShape(.circle).controlSize(.small)
                answerAllMenu
            }
        }
        .frame(height: titlebar.height)
        .padding(.leading, max(0, titlebar.buttonsMaxX + 12 - 20))
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }

    private var answerAllMenu: some View {
        let count = model.pendingAlerts.count
        return Menu {
            Button("Allow All \(count)…", systemImage: "checkmark") { confirmingAll = .allow }
            Button("Deny All \(count)…", systemImage: "nosign") { confirmingAll = .deny }
        } label: {
            Text("All")
        }
        .menuStyle(.button).glassButton().buttonBorderShape(.capsule).controlSize(.small)
        .fixedSize()
        .disabled(isResolving)
        .help("Answer all \(count) alerts with the Server, Port and Remember choices below")
        .accessibilityLabel("Answer all alerts")
    }


    private var subject: some View {
        HStack(alignment: .top, spacing: 14) {
            AppIconTile(app: alert.app, size: 56)
                .overlay(alignment: .bottomTrailing) {
                    Image(systemName: alert.direction == .incoming ? "arrow.down.left" : "arrow.up.right")
                        .font(.system(size: 9, weight: .bold))
                        .foregroundStyle(alert.direction == .incoming ? Theme.incoming : Theme.outgoing)
                        .frame(width: 20, height: 20)
                        .background(Circle().fill(.background))
                        .overlay(Circle().strokeBorder(Theme.hairline.opacity(0.6)))
                        .offset(x: 5, y: 5)
                        .accessibilityHidden(true)
                }
            VStack(alignment: .leading, spacing: 4) {
                Text(title)
                    .font(.title2.weight(.bold))
                    .lineLimit(model.alertShowsInsight ? 1 : 2, reservesSpace: true)
                    .help(title)
                    .truncationMode(.middle)
                Text(alert.detailLine).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                Text(alert.attemptCount > 1 ? "Tried \(alert.attemptCount) times" : " ")
                    .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                    .accessibilityHidden(alert.attemptCount <= 1)
            }
            Spacer(minLength: 0)
            AlertProgramMenu(app: alert.app, pid: alert.pid) { confirmingQuit = $0 }
        }
        .contentShape(Rectangle())
        .gesture(WindowDragGesture())
    }


    @ViewBuilder private var changedProgramWarning: some View {
        if !model.changedProgramRules(for: alert.app).isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention).accessibilityHidden(true)
                Text("This program changed since your rule for it was made. Allow trusts the new version.")
                    .font(.callout).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .accessibilityElement(children: .combine)
        }
    }


    private var detailsCard: some View {
        VStack(alignment: .leading, spacing: 6) {
            VStack(spacing: 0) {
                DetailRow("Address") { Text(alert.endpoint.isAddressUnknown ? "Unknown" : alert.endpoint.ip).textSelection(.enabled).tabularNumbers().lineLimit(1) }
                if model.settings.showLocations {
                    Divider()
                    DetailRow("Location") {
                        if let location { Text("\(location) \(Text("(approx.)").foregroundStyle(.secondary))").lineLimit(1) }
                        else { Text("Unknown").foregroundStyle(.secondary) }
                    }
                }
                Divider()
                DetailRow("Interface") { Text(alert.interface.displayName).lineLimit(1) }
                Divider()
                DetailRow("Signed by") { signingLabel.lineLimit(1) }
                destinationRows
                if showDetails, let parent {
                    Divider()
                    DetailRow("Parent app") { Text(parent.path).font(.egMonoSmall).textSelection(.enabled) }
                }
                if showDetails {
                    Divider()
                    DetailRow("Path") { Text(alert.app.path).font(.egMonoSmall).textSelection(.enabled) }
                    if let identifier {
                        Divider()
                        DetailRow("Identifier") { Text(identifier).font(.egMonoSmall).textSelection(.enabled) }
                    }
                    if let pid = alert.pid {
                        Divider()
                        DetailRow("Process ID") { Text(String(pid)).textSelection(.enabled).tabularNumbers() }
                    }
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 2)
            .background(.fill.quaternary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Theme.hairline.opacity(0.35)))

            Button {
                withAnimation(.snappy(duration: 0.2)) { showDetails.toggle() }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .bold))
                        .rotationEffect(.degrees(showDetails ? 90 : 0))
                    Text(showDetails ? "Hide details" : "Show details")
                }
                .font(.callout.weight(.semibold))
                .foregroundStyle(Theme.accent)
            }
            .buttonStyle(.plain)
            .accessibilityValue(showDetails ? "Expanded" : "Collapsed")
        }
    }

    @ViewBuilder private var destinationRows: some View {
        let insight = model.alertInsight(for: alert)
        Divider()
        DetailRow("Name") {
            if let host = alert.endpoint.host { Text(host).lineLimit(1).truncationMode(.middle).textSelection(.enabled) }
            else if let name = insight.reverseName { Text("\(name) (reverse DNS)").lineLimit(1).truncationMode(.middle) }
            else if model.canLookUpName(for: alert) {
                Button("Look Up") { Task { await model.lookUpName(for: alert) } }.buttonStyle(.link)
            } else { Text("None").foregroundStyle(.secondary) }
        }
        Divider()
        DetailRow("Owner") {
            if let owner = insight.owner { Text("\(owner.organization) (AS\(String(owner.number)))").lineLimit(1) }
            else { Text("Unknown").foregroundStyle(.secondary) }
        }
        Divider()
        DetailRow("Service") {
            if let match = insight.tracker {
                Text("\(match.tracker.name) by \(match.tracker.company), \(match.tracker.category.title)").lineLimit(1)
            } else {
                Text(PortServices.name(for: alert.endpoint.servicePort(alert.direction)) ?? "Unknown").foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    private var signingLabel: some View {
        let signing = alert.app.signing
        return HStack(alignment: .firstTextBaseline, spacing: 6) {
            Image(systemName: signing.isVerified ? "checkmark.shield.fill" : "exclamationmark.shield.fill")
                .foregroundStyle(signing.isVerified ? Theme.allowed : Theme.attention)
                .accessibilityHidden(true)
            Text(signing.summary)
        }
    }


    private var scopeControls: some View {
        VStack(alignment: .leading, spacing: 10) {
            ScopePicker(title: "Server", options: serverOptions, selection: $serverScope, style: .menu)
                .help(serverOptions.first { $0.0 == serverScope }?.1 ?? "")
            HStack(alignment: .top, spacing: 12) {
                ScopePicker(title: "Port", options: [(.one, alert.endpoint.servicePort(alert.direction) == 0 ? alert.endpoint.transport.title : String(alert.endpoint.servicePort(alert.direction))), (.any, "Any")], selection: $portScope)
                ScopePicker(title: "Remember", options: AlertDecision.Remember.allCases.filter { $0 != .once || !model.isSuggestion(alert) }.map { ($0, $0.title) },
                            selection: $remember, style: .menu)
            }
            Text(decision.summary(for: alert))
                .font(.callout).foregroundStyle(.secondary)
                .lineLimit(2, reservesSpace: true)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12).padding(.vertical, 8)
                .background(Theme.accent.opacity(0.1), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        }
    }


    @ViewBuilder private var footer: some View {
        if let force = confirmingQuit, let pid = alert.pid { confirmQuitFooter(force: force, pid: pid) }
        else if let action = confirmingAll { confirmAllFooter(action) } else { answerFooter }
    }

    private func confirmQuitFooter(force: Bool, pid: Int32) -> some View {
        HStack(spacing: 8) {
            Text(force ? "Force quit \(alert.app.name)? Unsaved work is lost." : "Quit \(alert.app.name)?")
                .font(.callout.weight(.semibold)).lineLimit(2)
            Spacer(minLength: 8)
            Button("Cancel") { confirmingQuit = nil }
                .glassButton().buttonBorderShape(.capsule).controlSize(.large)
                .keyboardShortcut(.cancelAction)
            Button(force ? "Force Quit" : "Quit") {
                model.quitProgram(alert.app, pid: pid, force: force)
                confirmingQuit = nil
            }
            .glassButton(prominent: true).buttonBorderShape(.capsule).controlSize(.large)
            .tint(Theme.denied)
        }
    }

    private func confirmAllFooter(_ action: RuleAction) -> some View {
        let alerts = model.pendingAlerts
        var seen = Set<String>()
        let apps = alerts.map(\.app).filter { seen.insert($0.id).inserted }.map(\.name)
        let named = apps.prefix(2).joined(separator: ", ") + (apps.count > 2 ? " and \(apps.count - 2) more" : "")
        return HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 1) {
                Text(action == .allow ? "Allow all \(alerts.count) alerts?" : "Deny all \(alerts.count) alerts?")
                    .font(.callout.weight(.semibold))
                Text("\(named), each with the choices above").font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 8)
            Button("Cancel") { confirmingAll = nil }
                .glassButton().buttonBorderShape(.capsule).controlSize(.large)
                .keyboardShortcut(.cancelAction)
            Button(action == .allow ? "Allow All" : "Deny All") { resolveAll(action) }
                .glassButton(prominent: true).buttonBorderShape(.capsule).controlSize(.large)
                .tint(action == .deny ? Theme.denied : nil)
        }
        .disabled(isResolving)
    }

    private var answerFooter: some View {
        HStack(spacing: 8) {
            Button("More Options…") {
                model.presentNewRuleEditor(for: alert, decision: decision)
            }
            .buttonStyle(.plain)
            .font(.callout.weight(.semibold))
            .foregroundStyle(Theme.accent)
            .help("Open the full rule editor")
            Spacer()
            Button { resolve(.deny) } label: {
                Label("Deny", systemImage: "nosign").frame(minWidth: 76)
            }
            .glassButton().buttonBorderShape(.capsule).controlSize(.large)
            .foregroundStyle(Theme.denied)
            .keyboardShortcut(keyboardArmed ? KeyboardShortcut("d", modifiers: .command) : nil)
            .help("Deny (⌘D)")
            Button { resolve(.allow) } label: {
                Label("Allow", systemImage: "checkmark").frame(minWidth: 76)
            }
            .glassButton(prominent: true).buttonBorderShape(.capsule).controlSize(.large)
            .keyboardShortcut(keyboardArmed && !editingNotes ? KeyboardShortcut.defaultAction : nil)
            .help("Allow (Return)")
        }
        .disabled(isResolving)
        .task {
            try? await Task.sleep(for: .milliseconds(700))
            keyboardArmed = true
        }
    }

    private func resolve(_ action: RuleAction) {
        guard !isResolving else { return }
        isResolving = true
        let chosen = decision(action)
        Task {
            await model.resolveAlert(alert, decision: chosen)
            isResolving = false
        }
    }

    private func resolveAll(_ action: RuleAction) {
        guard !isResolving else { return }
        isResolving = true
        var chosen = decision(action)
        chosen.notes = nil
        Task {
            await model.resolveAllAlerts(decision: chosen)
            isResolving = false
        }
    }
}


private struct DetailRow<Value: View>: View {
    let label: String
    let value: Value
    init(_ label: String, @ViewBuilder value: () -> Value) { self.label = label; self.value = value() }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).foregroundStyle(.secondary).frame(width: 84, alignment: .leading)
            value.frame(maxWidth: .infinity, alignment: .leading)
        }
        .font(.callout)
        .padding(.vertical, 7)
        .accessibilityElement(children: .combine)
    }
}

private struct ScopePicker<Value: Hashable, Style: PickerStyle>: View {
    let title: String
    let options: [(Value, String)]
    @Binding var selection: Value
    var style: Style

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Picker(title, selection: $selection) {
                ForEach(options, id: \.0) { value, label in
                    Text(label).tag(value)
                }
            }
            .pickerStyle(style)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

extension ScopePicker where Style == SegmentedPickerStyle {
    init(title: String, options: [(Value, String)], selection: Binding<Value>) {
        self.init(title: title, options: options, selection: selection, style: .segmented)
    }
}

#Preview("Alert (no pending alert renders nothing)") { ConnectionAlertView().environment(AppModel.preview).padding(40) }
