import SwiftUI
import ENGFCore

struct QuarantineScreen: View {
    @Environment(AppModel.self) private var model
    @State private var report: NewAppReport?
    @State private var answers: [String: NewAppReport.Advice] = [:]
    @State private var rest: NewAppReport.Advice?
    @State private var server: String?
    @State private var showInspector = true

    private struct Inputs: Hashable {
        let id: String?
        let rules: Int, findings: Int, answers: Int, minute: Int
    }

    var body: some View {
        @Bindable var model = model
        let watches = found
        VSplitView {
            NewAppsTable(watches: watches, selection: $model.selectedNewAppID)
                .frame(minHeight: 110, idealHeight: 180)
            Group {
                if let report, report.watch.id == model.selectedNewAppID {
                    NewAppReportView(report: report, answers: $answers, rest: $rest, server: $server) { refresh() }
                } else {
                    ContentUnavailableView(watches.isEmpty ? tr("No New Applications") : tr("No Application Selected"), systemImage: Route.quarantine.symbolName)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 240, maxHeight: .infinity)
            .layoutPriority(1)
        }
        .navigationTitle(Route.quarantine.title)
        .navigationSubtitle(subtitle)
        .toolbar { toolbar }
        .columnInspector(isPresented: $showInspector, width: .wide) {
            if let report, report.watch.id == model.selectedNewAppID {
                NewAppInspector(report: report, server: report.servers.first { $0.id == server }) { refresh() }
            } else {
                ContentUnavailableView(tr("No Application Selected"), systemImage: "sidebar.trailing")
            }
        }
        .onAppear { if model.selectedNewAppID == nil { model.selectedNewAppID = (watches.first(where: \.isReady) ?? watches.first)?.id } }
        .onChange(of: model.selectedNewAppID) { answers = [:]; rest = nil; server = nil }
        .task(id: Inputs(id: model.selectedNewAppID, rules: model.rules.count, findings: model.openSecurityAlerts.count,
                         answers: model.newAppAnswerCount, minute: model.cellMinute)) { refresh() }
    }

    private var found: [NewAppWatch] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        return model.newApps.watches.filter { needle.isEmpty || $0.app.name.localizedCaseInsensitiveContains(needle) }
            .sorted { ($0.isReady ? 0 : 1, $0.ends) < ($1.isReady ? 0 : 1, $1.ends) }
    }

    private var subtitle: String {
        let ready = model.newApps.watches.count(where: \.isReady), watched = model.newApps.watches.count - ready
        return tr("\(ready) reports ready, \(watched) watched")
    }

    private func refresh() { report = model.selectedNewAppID.flatMap { model.newApps[$0] }.map(model.newAppReport) }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Button(tr("Check Servers"), systemImage: "shield.lefthalf.filled") {
                if let report { model.uncheckedAddresses(of: report).forEach(model.checkReputation(ofIP:)) }
            }
            .disabled(report.map { model.uncheckedAddresses(of: $0).isEmpty } ?? true)
            .help(tr("Ask your reputation services about up to 25 of its addresses that were not checked yet"))
            Button(tr("Save Report…"), systemImage: "square.and.arrow.down") {
                if let report, let problem = RecordingExport.save(model.exportNewAppReport(report)) { model.lastError = problem }
            }
            .disabled(report == nil)
            .help(tr("Save every connection and suggestion as Markdown and JSON"))
        }
        ToolbarItem {
            Button(tr("Inspector"), systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help(tr("Show or hide what is known about the program or the selected server"))
        }
    }
}

private struct NewAppsTable: View {
    @Environment(AppModel.self) private var model
    let watches: [NewAppWatch]
    @Binding var selection: String?

    var body: some View {
        let _ = (model.cellMinute, model.programMarks)
        ListTable(watches, name: "newApps", label: tr("New applications"), columns: columns, fill: "name", selection: $selection.asSet()) { ids in
            if let watch = watches.first(where: { ids.contains($0.id) }) {
                if !watch.isReady { Button(tr("Show Report Now"), systemImage: "checklist") { model.finishWatchNow(watch.id) } }
                Button(tr("Show Connections"), systemImage: "waveform.path.ecg") { model.navigate(to: .networkMonitor, search: watch.app.name) }
                Divider()
                Button(tr("Remove without Rules"), systemImage: "xmark") { model.dismissNewApp(watch.id) }
            }
        }
        .programMarks(of: watches.map(\.app))
    }

    private var columns: [OutlineColumn<NewAppWatch>] {
        let now = model.clock()
        return [
            OutlineColumn(id: "name", title: tr("Application"), ideal: 260, min: 140, order: KeyPathComparator(\.app.name)) {
                let mark = model.programMarks[$0.app.path]
                return CellContent(parts: [CellContent.icon($0.app, size: 18), .space(4), .text($0.app.name)] + (mark.map { [$0.tag] } ?? []),
                                   help: [$0.app.path, mark?.help].compactMap(\.self).joined(separator: "\n"))
            },
            OutlineColumn(id: "state", title: tr("State"), ideal: 170, min: 90, order: KeyPathComparator(\.ends)) { watch in
                watch.isReady ? .text(tr("Report ready"), color: NSColor(Theme.attention))
                    : .text(tr("Watched, \(Self.left(watch.ends.timeIntervalSince(now)))"), color: .secondaryLabelColor)
            },
            OutlineColumn(id: "filtering", title: tr("Filtering"), ideal: 120, min: 80, order: nil) { watch in
                let rule = model.rule(id: watch.ruleID)
                return .text(rule == nil ? tr("As usual") : rule?.action == .deny ? tr("Blocked##state") : tr("Let through"),
                             color: rule == nil ? .secondaryLabelColor : NSColor(rule?.action == .deny ? Theme.problem : Theme.allowed))
            },
            OutlineColumn(id: "signed", title: tr("Signed by"), ideal: 180, min: 80, order: nil) {
                .text($0.app.signing.isVerified ? $0.app.signing.signerName ?? tr("Verified developer") : tr("Nobody verified"),
                      color: $0.app.signing.isVerified ? .secondaryLabelColor : NSColor(Theme.attention))
            },
            OutlineColumn(id: "first", title: tr("First Seen"), ideal: 130, min: 80, order: KeyPathComparator(\.started)) {
                .text($0.started.formatted(.dateTime.month().day().hour().minute()))
            },
        ]
    }

    static func left(_ seconds: TimeInterval) -> String {
        let hours = Int((max(0, seconds) / 3_600).rounded(.up))
        return hours > 48 ? tr("\((hours + 23) / 24) days left") : tr("\(hours) hours left")
    }
}

enum AdviceStyle {
    static func title(_ advice: NewAppReport.Advice) -> String { switch advice { case .allow: tr("Allow"); case .ask: tr("Ask"); case .block: tr("Block") } }
    static func color(_ advice: NewAppReport.Advice) -> Color {
        switch advice { case .allow: Theme.allowed; case .ask: Theme.attention; case .block: Theme.problem }
    }
    static func tone(_ advice: NewAppReport.Advice) -> TagLabel.Tone { switch advice { case .allow: .success; case .ask: .warning; case .block: .danger } }
    static func program(_ advice: NewAppReport.Advice) -> String {
        switch advice { case .allow: tr("Nothing against it"); case .ask: tr("Look closer"); case .block: tr("Dangerous") }
    }
}

private struct NewAppReportView: View {
    @Environment(AppModel.self) private var model
    let report: NewAppReport
    @Binding var answers: [String: NewAppReport.Advice]
    @Binding var rest: NewAppReport.Advice?
    @Binding var server: String?
    let changed: () -> Void
    @State private var expanded: Set<String> = []
    @State private var sortOrder: [KeyPathComparator<Row>] = []
    @AppStorage("engf.newAppServers.columnLayout") private var storedColumns = Data()

    nonisolated struct Row: Identifiable, Sendable {
        let id: String
        let server: NewAppReport.Server
        var connection: Connection?
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header.padding(Theme.Spacing.m)
            Divider()
            if report.servers.isEmpty {
                ContentUnavailableView(tr("No Connections Yet"), systemImage: "network")
            } else {
                table
            }
            Divider()
            footer.padding(Theme.Spacing.m)
        }
    }

    private var header: some View {
        HStack(alignment: .top, spacing: Theme.Spacing.m) {
            AppIconTile(app: report.watch.app, size: 40)
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                HStack(spacing: Theme.Spacing.s) {
                    Text(report.watch.app.name).font(.title3.weight(.semibold))
                    TagLabel(AdviceStyle.program(report.advice), tone: AdviceStyle.tone(report.advice))
                }
                ForEach(report.reasons.prefix(4), id: \.self) { Text(shown($0)).font(.callout).foregroundStyle(.secondary).lineLimit(2) }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: Theme.Spacing.xxs) {
                Text(tr("\(report.count(.allow)) to allow, \(report.count(.ask)) to look at, \(report.count(.block)) to block")).font(.callout)
                Text(tr("Sent \(Formatting.bytes(report.bytesSent)), received \(Formatting.bytes(report.bytesReceived))"))
                    .font(.callout).foregroundStyle(.secondary).tabularNumbers()
                if !report.countryCodes.isEmpty {
                    Text(tr("\(report.countryCodes.count) countries")).font(.callout).foregroundStyle(.secondary)
                        .help(Set(report.servers.flatMap(\.connections).compactMap(\.endpoint.geo?.countryTitle)).sorted().joined(separator: ", "))
                }
            }
        }
    }

    private var table: some View {
        let rows = report.servers.map { Row(id: $0.id, server: $0) }
        return OutlineTable(rows: sortOrder.isEmpty ? rows : rows.sorted(using: sortOrder),
                            children: { row in
                                row.connection == nil ? row.server.connections.map { Row(id: "\(row.id)|\($0.id)", server: row.server, connection: $0) } : []
                            },
                            opens: { $0.connection == nil }, columns: columns, expanded: expanded,
                            setExpanded: { id, isOpen in if isOpen { expanded.insert(id) } else { expanded.remove(id) } },
                            selection: Binding(get: { server.map { [$0] } ?? [] }, set: { chosen in server = chosen.first }), sortOrder: $sortOrder,
                            layout: $storedColumns.columnLayout(former: nil), accessibilityLabel: tr("Servers of \(report.watch.app.name)"),
                            style: OutlineStyle(autoresizing: .noColumnAutoresizing, fillColumn: "why"),
                            menu: { row in row.map { NSHostingMenu(rootView: menu($0)) } },
                            perform: { _, row in CellMenu.show(choices(row.server), model) })
    }

    @ViewBuilder private func menu(_ row: Row) -> some View {
        choices(row.server)
        if let connection = row.connection {
            Divider()
            Button(tr("Show in Network Monitor"), systemImage: "waveform.path.ecg") { model.showInMonitor(connection) }
        }
    }

    @ViewBuilder private func choices(_ server: NewAppReport.Server) -> some View {
        ForEach(NewAppReport.Advice.allCases, id: \.self) { advice in
            Button(advice == server.advice ? tr("\(AdviceStyle.title(advice)) (Suggested)") : AdviceStyle.title(advice)) { answers[server.id] = advice }
        }
    }

    private func answer(_ server: NewAppReport.Server) -> NewAppReport.Advice { answers[server.id] ?? server.advice }

    private var columns: [OutlineColumn<Row>] {
        [
            OutlineColumn(id: "server", title: tr("Server"), ideal: 170, min: 120, isFixed: true, order: KeyPathComparator(\.server.title)) { row in
                .text(row.connection.map { $0.endpoint.displayHost } ?? row.server.title, color: row.connection == nil ? .labelColor : .secondaryLabelColor,
                      help: row.connection?.endpoint.ip ?? row.server.title)
            },
            OutlineColumn(id: "suggested", title: tr("Suggested"), ideal: 76, min: 60, order: KeyPathComparator(\.server.advice, order: .reverse)) { row in
                guard row.connection == nil else { return .text("") }
                return CellContent(parts: [.tag(AdviceStyle.title(row.server.advice), color: NSColor(AdviceStyle.color(row.server.advice)))])
            },
            OutlineColumn(id: "rule", title: tr("Rule"), ideal: 100, min: 64, order: nil) { row in
                guard row.connection == nil else { return .text(row.connection?.isDenied == true ? tr("Denied") : tr("Allowed"), color: .secondaryLabelColor) }
                let title = AdviceStyle.title(answer(row.server))
                return CellContent(parts: [.choice(title, .init(id: "rule", label: tr("Rule for \(row.server.title)")))], label: tr("Rule: \(title)"))
            },
            OutlineColumn(id: "why", title: tr("Why"), ideal: 170, min: 120, order: nil) { row in
                let text = row.connection.map { shown($0.verdict.reason) } ?? (row.server.reasons.isEmpty ? tr("Nothing against it") : row.server.reasons.map { shown($0) }.joined(separator: ". "))
                return .text(text, color: .secondaryLabelColor, help: text)
            },
            OutlineColumn(id: "location", title: MonitorExport.Column.location.title, ideal: 124, min: 80, isAvailable: model.features.locations, order: nil) { row in
                let connections = row.connection.map { [$0] } ?? row.server.connections
                let place = GroupLocation.text(for: connections, groupedByCountry: false)
                let flags = GroupLocation.countryCodes(of: connections).prefix(3).compactMap { model.countryFlags.flag(for: $0) }
                    .map { CellContent.Part.flag($0.image, isRectangular: $0.isRectangular, width: 16) }
                return CellContent(parts: flags + [.text(place, color: .secondaryLabelColor)], help: place)
            },
            OutlineColumn(id: "port", title: MonitorExport.Column.port.title, ideal: 104, min: 56, order: nil) { row in
                let ports = PortServices.list(row.connection.map { [$0] } ?? row.server.connections)
                return .text(ports, color: .secondaryLabelColor, help: ports)
            },
            OutlineColumn(id: "count", title: tr("Connections"), ideal: 80, min: 60, isTrailing: true, order: KeyPathComparator(\.server.connectionCount)) { row in
                .number(Formatting.count(row.connection?.connectionCount ?? row.server.connectionCount))
            },
            OutlineColumn(id: "sent", title: tr("Sent"), ideal: 64, min: 56, isTrailing: true, order: KeyPathComparator(\.server.bytesSent)) { row in
                .number(Formatting.bytes(row.connection?.bytesSent ?? row.server.bytesSent))
            },
            OutlineColumn(id: "received", title: tr("Received"), ideal: 66, min: 56, isTrailing: true, order: KeyPathComparator(\.server.bytesReceived)) { row in
                .number(Formatting.bytes(row.connection?.bytesReceived ?? row.server.bytesReceived))
            },
        ]
    }

    private var footer: some View {
        HStack(spacing: Theme.Spacing.m) {
            Picker(tr("Every other server"), selection: Binding(get: { rest ?? report.rest }, set: { rest = $0 })) {
                ForEach(NewAppReport.Advice.allCases, id: \.self) { Text($0 == report.rest ? tr("\(AdviceStyle.title($0)) (Suggested)") : AdviceStyle.title($0)).tag($0) }
            }
            .fixedSize()
            Menu(tr("Set All")) {
                Button(tr("Use Suggestions")) { answers = [:]; rest = nil }
                ForEach(NewAppReport.Advice.allCases, id: \.self) { advice in
                    Button(AdviceStyle.title(advice)) { for server in report.servers { answers[server.id] = advice } }
                }
            }
            .fixedSize()
            Spacer()
            if !report.watch.isReady {
                Button(tr("Stop Watching")) { model.finishWatchNow(report.watch.id); changed() }.help(tr("End the watching now and keep the report"))
            }
            Button(tr("Remove")) { model.dismissNewApp(report.watch.id) }.help(tr("Take the application out of Quarantine without making rules"))
            Button(tr("Make Rules")) { model.applyNewAppReport(report, answers: answers, rest: rest ?? report.rest) }
                .buttonStyle(.borderedProminent)
                .help(tr("Make the rules chosen here and take the application out of Quarantine"))
        }
    }
}

private struct NewAppInspector: View {
    private static func denied(_ server: NewAppReport.Server) -> String {
        let text = tr("\(server.deniedCount) of \(server.connectionCount)")
        return server.isDeniedAtLeast ? tr("At least \(text)") : text
    }

    @Environment(AppModel.self) private var model
    let report: NewAppReport
    let server: NewAppReport.Server?
    let changed: () -> Void

    var body: some View {
        if let server { serverDetails(server) } else { program }
    }

    private func serverDetails(_ server: NewAppReport.Server) -> some View {
        Form {
            Section(server.title) {
                LabeledContent(tr("Suggested")) { TagLabel(AdviceStyle.title(server.advice), tone: AdviceStyle.tone(server.advice)) }
                ForEach(server.reasons, id: \.self) { Text(shown($0)).fixedSize(horizontal: false, vertical: true) }
                LabeledContent(tr("Last used")) { Text(server.lastSeen, format: .dateTime.month().day().hour().minute()) }
                if server.deniedCount > 0 { LabeledContent(tr("Denied")) { Text(Self.denied(server)) } }
            }
            if let busiest = server.connections.first {
                AlertChecksSections(alert: PendingAlert(id: Self.alertID, app: busiest.app, endpoint: busiest.endpoint, direction: busiest.direction),
                                    showsProgram: false)
            }
        }
        .formStyle(.grouped)
    }

    private static let alertID = UUID()

    private var program: some View {
        let app = report.watch.app
        return ScrollView {
            VStack(alignment: .leading, spacing: Theme.Spacing.l) {
                InspectedAppHeader(app: app, isLive: false)
                if model.features.ai || model.aiExplanation(for: AppModel.aiReportID(report.watch)) != nil { assistant }
                InspectedBinaryCard(path: app.path, offersLookup: model.offersProgramLookup(app), offersScan: model.offersProgramScan(app))
                InspectedAppIdentityCard(app: app)
                ProgramFlawsCard(app: app)
                TlsPostureCard(app: app)
                AccessPolicyCard(app: app)
            }
            .padding(Theme.Spacing.l)
        }
        .task(id: app.path) {
            await model.checkAccessPolicy(for: app)
            guard let hash = await AlertProgramLookup.hash(app.path), model.newAppHashes[app.id] != hash else { return }
            model.newAppHashes[app.id] = hash
            changed()
        }
    }

    private var assistant: some View {
        let id = AppModel.aiReportID(report.watch)
        return SectionCard(tr("AI Assessment"), symbol: "sparkles") {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                if model.aiBusy(for: id) {
                    ProgressView().controlSize(.small)
                } else {
                    if let text = model.aiExplanation(for: id) { Text(text).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true) }
                    Button(model.aiExplanation(for: id) == nil ? tr("Ask about This Application") : tr("Ask Again"), systemImage: "sparkles") {
                        model.clearAIExplanation(for: id)
                        model.askAIAbout(report: report)
                    }
                    .disabled(!model.aiConfigured)
                }
            }
        }
    }
}

struct NewAppWatchCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        SectionCard(tr("Report"), symbol: Route.quarantine.symbolName) {
            if let watch = model.newApps[app.id] {
                Button(watch.isReady ? tr("Show Report") : tr("Show What Is Known So Far"), systemImage: "checklist") {
                    model.selectedNewAppID = watch.id
                    model.navigate(to: .quarantine)
                }
            } else {
                Menu(tr("Watch and Report"), systemImage: "eye") {
                    ForEach(NewAppLedger.days, id: \.self) { days in Button(Self.title(days)) { model.watch(app, days: days) } }
                }
                .disabled(!model.canWatch(app))
            }
        }
    }

    static func title(_ days: Int) -> String { tr("\(days) Days") }
}
