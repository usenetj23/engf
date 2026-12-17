import SwiftUI
import ENGFCore

struct ApplicationInspector: View {
    @Environment(AppModel.self) private var model
    let app: ApplicationSummary?
    @Binding var decision: AppDecisionRequest?
    @Binding var showGroups: Bool
    @State private var showsAllRules = false
    @State private var binary: BinaryState = .reading
    @State private var showsLibraries = false
    @State private var containing: LocalServicesScreen.ContainTarget?

    private enum BinaryState {
        case reading
        case read(BinaryDetails)
        case failed(String)
    }

    var body: some View {
        Group {
            if let summary = app {
                content(summary)
            } else {
                EmptyState("No Application Selected", systemImage: "square.grid.2x2",
                           message: "Select an application to see its identity, rules and recent connections.")
            }
        }
    }


    private func content(_ summary: ApplicationSummary) -> some View {
        contentBody(summary)
            .sheet(item: $containing) { ContainAgentSheet(agent: $0.agent, known: $0.known) }
    }

    private func contentBody(_ summary: ApplicationSummary) -> some View {
        let app = summary.app
        let rules = showsAllRules ? model.rulesAffecting(app) : model.rules(for: app).sorted { $0.createdAt < $1.createdAt }
        let recent = model.connections.filter { $0.app.id == app.id }

        return ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                header(app, isLive: summary.isLive)
                    .task(id: app.path) { await model.checkAccessPolicy(for: app) }
                identity(app)
                binaryCard
                    .task(id: app.path) { await loadBinary(path: app.path) }
                traffic(summary)
                TlsPostureCard(app: app)
                AccessPolicyCard(app: app)
                AppLimitsCard(app: app)
                    .id(app.id)
                RecordingCard(app: app)
                rulesCard(app, rules: rules)
                groupsCard(app)
                connectionsCard(app, recent: recent)
            }
            .padding(Theme.Spacing.l)
        }
    }

    private func header(_ app: AppIdentity, isLive: Bool) -> some View {
        HStack(spacing: Theme.Spacing.m) {
            AppIconTile(app: app, size: 44)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(app.name).font(.title3.weight(.semibold)).lineLimit(2)
                    if isLive { LiveDot(size: 7) }
                }
                SigningLabel(signing: app.signing).font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }


    private func identity(_ app: AppIdentity) -> some View {
        SectionCard("Identity", symbol: "person.text.rectangle.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if let bundleID = app.bundleID {
                    KeyValueRow("Bundle ID") { Text(bundleID).font(.egMonoSmall).textSelection(.enabled) }
                }
                if let helper = app.helperName {
                    KeyValueRow("Helper", helper)
                }
                if let team = app.signing.teamID {
                    KeyValueRow("Team ID") { Text(team).font(.egMonoSmall).textSelection(.enabled) }
                }
                KeyValueRow("Signing", app.signingSummary)
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    Text("Path").font(.callout).foregroundStyle(.secondary)
                    Text(app.path).font(.egMonoSmall).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                }
                Button("Reveal in Finder", systemImage: "folder") { FinderReveal.reveal(path: app.path) }
                    .disabled(!FileManager.default.fileExists(atPath: app.path))
                    .controlSize(.small)
            }
        }
    }


    @concurrent private static func read(path: String) async -> BinaryState {
        do { return .read(try BinaryDetails.inspect(path: path)) }
        catch .tooLarge { return .failed("Too large to read") }
        catch .notAFile { return .failed("Not a file") }
        catch { return .failed("Not readable") }
    }

    private func loadBinary(path: String) async {
        binary = .reading
        showsLibraries = false
        let result = await Self.read(path: path)
        guard !Task.isCancelled else { return }
        binary = result
    }

    private var binaryCard: some View {
        SectionCard("Binary", symbol: "shippingbox.fill") {
            switch binary {
            case .reading:
                ProgressView().controlSize(.small)
            case .failed(let reason):
                Text(reason).font(.callout).foregroundStyle(.secondary)
            case .read(let details):
                binaryRows(details)
            }
        }
    }

    private func binaryRows(_ details: BinaryDetails) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                Text("SHA-256").font(.callout).foregroundStyle(.secondary)
                Text(details.sha256).font(.egMonoSmall).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            }
            KeyValueRow("Size", Formatting.bytes(UInt64(details.size)))
            KeyValueRow("Architectures", details.architectures.isEmpty ? "Not a Mach-O file" : details.architectures.joined(separator: ", "))
            KeyValueRow("Entropy") {
                Text(String(format: "%.2f bits per byte", details.entropy)).tabularNumbers()
                    .foregroundStyle(details.looksPackedOrEncrypted ? Theme.attention : .primary)
            }
            if details.looksPackedOrEncrypted {
                Label("Looks packed or encrypted", systemImage: "exclamationmark.triangle.fill")
                    .font(.callout).foregroundStyle(Theme.attention)
                    .help("Its \(details.entropyOfWholeFile ? "data" : "code") is as random as compressed or encrypted data, which is how packers hide a program")
            }
            if !details.libraries.isEmpty {
                DisclosureGroup("Linked libraries (\(Formatting.count(details.libraries.count)))", isExpanded: $showsLibraries) {
                    VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                        ForEach(details.libraries, id: \.self) { Text($0).font(.egMonoSmall).textSelection(.enabled).lineLimit(2).truncationMode(.middle) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
    }


    private func traffic(_ s: ApplicationSummary) -> some View {
        SectionCard("Traffic", symbol: "arrow.up.arrow.down") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                KeyValueRow("Sent") { Text(Formatting.bytes(s.bytesSent)).foregroundStyle(Theme.outgoing) }
                KeyValueRow("Received") { Text(Formatting.bytes(s.bytesReceived)).foregroundStyle(Theme.incoming) }
                KeyValueRow("Connections allowed", Formatting.count(s.allowedCount))
                KeyValueRow("Connections denied", Formatting.count(s.deniedCount))
                KeyValueRow("Last activity", s.lastSeen.map { Formatting.relativeTime(from: $0) }.map { $0 == "now" ? $0 : "\($0) ago" } ?? "Never")
            }
        }
    }


    private func rulesCard(_ app: AppIdentity, rules: [Rule]) -> some View {
        SectionCard("Rules", symbol: "list.bullet.rectangle.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                Picker("Rules shown", selection: $showsAllRules) {
                    Text("Its Own").tag(false)
                    Text("All That Apply").tag(true)
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                if rules.isEmpty {
                    Text(showsAllRules ? "No rule applies to \(app.name)." : "No rules apply specifically to \(app.name).")
                        .font(.callout).foregroundStyle(.secondary)
                } else {
                    VStack(spacing: Theme.Spacing.s) {
                        ForEach(rules) { rule in ruleRow(rule) }
                    }
                }
                ControlGroup {
                    Button("Allow All…") { decision = AppDecisionRequest(app: app, action: .allow) }
                    Button("Deny All…") { decision = AppDecisionRequest(app: app, action: .deny) }
                }
                .help("Allow or deny every connection of \(app.name) with one rule")
                SecondaryActions {
                    Button("New Rule…", systemImage: "plus") { model.presentNewRuleEditor(forApp: app) }
                    if let known = KnownAgent.match(name: app.name, path: app.path) {
                        Button("Contain This Agent…", systemImage: "lock.shield") { containing = .init(agent: app.ref(), known: known) }
                            .help("Limit this agent, and every program it starts, to its provider and the servers you tick")
                    }
                }
                if let group = model.containmentGroup(for: app.ref()) {
                    Toggle("Contained", isOn: Binding(get: { group.isEnabled }, set: { model.setGroupEnabled(group.id, $0) }))
                        .toggleStyle(.switch)
                        .help("The rule group \(group.name) limits this agent. Turn it off to lift the limit.")
                }
            }
        }
    }

    private func ruleRow(_ rule: Rule) -> some View {
        let group = model.group(id: rule.groupID)
        return HStack(alignment: .center, spacing: Theme.Spacing.s) {
            Toggle("Enable rule", isOn: Binding(get: { rule.isEnabled }, set: { model.setRuleEnabled(rule.id, $0) }))
                .labelsHidden().toggleStyle(.switch).controlSize(.mini)
            VStack(alignment: .leading, spacing: 1) {
                Text(model.ruleTitle(rule)).font(.callout).lineLimit(2).foregroundStyle(rule.isEnabled ? .primary : .secondary)
                Text(ruleCaption(rule, group: group)).font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            RuleBadge(action: rule.action)
            Button { model.presentRuleEditor(editing: rule) } label: { Image(systemName: "pencil") }
                .buttonStyle(.borderless)
                .help("Edit Rule")
                .accessibilityLabel("Edit rule")
        }
    }

    private func ruleCaption(_ rule: Rule, group: RuleGroup?) -> String {
        var parts: [String] = []
        if let g = group { parts.append(g.isEnabled ? g.name : "\(g.name) (off)") }
        parts.append(rule.lifetime.title)
        parts.append("\(Formatting.count(rule.matchCount)) \(rule.matchCount == 1 ? "match" : "matches")")
        return parts.joined(separator: ", ")
    }


    private func groupsCard(_ app: AppIdentity) -> some View {
        SectionCard("Application Groups", symbol: "folder.fill", accessory: {
            Button("Manage…") { showGroups = true }.controlSize(.small)
        }) {
            if model.appGroups.isEmpty {
                Text("No application groups yet.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    ForEach(model.appGroups) { group in
                        Toggle(group.name, isOn: membership(of: app, in: group)).toggleStyle(.checkbox)
                    }
                }
            }
        }
    }

    private func membership(of app: AppIdentity, in group: AppGroup) -> Binding<Bool> {
        Binding(
            get: { model.appGroups.first { $0.id == group.id }?.contains(app) ?? false },
            set: { member in
                guard var g = model.appGroups.first(where: { $0.id == group.id }) else { return }
                if member { if !g.contains(app) { g.members.append(app.ref()) } } else { g.members.removeAll { $0.matches(app) } }
                model.updateAppGroup(g)
            })
    }


    private func connectionsCard(_ app: AppIdentity, recent: [Connection]) -> some View {
        SectionCard("Recent Connections", symbol: "clock.fill") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if recent.isEmpty {
                    Text("No connections recorded.").font(.callout).foregroundStyle(.secondary)
                } else {
                    ForEach(recent.prefix(6)) { c in
                        Button { model.showInMonitor(c) } label: {
                            HStack(spacing: Theme.Spacing.s) {
                                RuleBadge(c.isDenied ? .denied : .allowed, size: 13)
                                VStack(alignment: .leading, spacing: 0) {
                                    Text(c.endpoint.displayHost).font(.egMonoSmall).lineLimit(1).truncationMode(.middle)
                                    Text("\(c.endpoint.transport.title), port \(PortServices.display(c.servicePort))")
                                        .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                                }
                                Spacer(minLength: 0)
                                Text(Formatting.relativeTime(from: c.lastSeen)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .help("Show in Network Monitor")
                    }
                }
                Button("Show All in Network Monitor", systemImage: "waveform.path.ecg") {
                    model.navigate(to: .networkMonitor, search: app.name)
                }
                .controlSize(.small)
                .disabled(recent.isEmpty)
            }
        }
    }
}
