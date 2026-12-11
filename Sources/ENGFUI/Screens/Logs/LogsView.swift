import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

public struct LogsView: View {
    @Environment(AppModel.self) private var model
    @State private var range = Range.hour
    @State private var span = TimeSpan.interval(from: Date().addingTimeInterval(-3600), to: Date())
    @AppStorage("engf.log.columns") private var storedColumns = Data()
    @State private var query = LogQuery()
    @State private var page = 0
    @State private var live = true
    @State private var fitRequest = 0
    @State private var entries: [LogEntry] = []
    @State private var selection: LogEntry.ID?
    @State private var showInspector = true
    @State private var saved: [SavedLogFilter] = []
    @State private var naming = false
    @State private var filterName = ""
    @State private var confirmClear = false
    @State private var problem: String?
    @State private var virusTotalTarget: String?

    static let pageSize = 1000

    enum Range: String, CaseIterable {
        case hour = "Last Hour", day = "Last 24 Hours", week = "Last 7 Days", all = "All", custom = "Custom"
        var seconds: TimeInterval? {
            switch self {
            case .hour: 3600
            case .day: 86_400
            case .week: 7 * 86_400
            case .all, .custom: nil
            }
        }
    }

    public init() {}

    private var selected: LogEntry? { entries.first { $0.id == selection } }

    private struct Request: Hashable {
        var range: Range
        var span: DateInterval
        var query: LogQuery
        var page: Int
        var revision: Int
    }

    public var body: some View {
        table
            .navigationTitle("Connection Log")
            .navigationSubtitle(subtitle)
            .searchable(text: $query.text, prompt: "Application, host, address or port")
            .toolbar { toolbar }
            .inspector(isPresented: $showInspector) {
                LogEntryInspector(entry: selected, onFilter: { query = query.filtering($0, to: $1) }, onAlso: { query = query.including($0, $1) })
                    .inspectorColumnWidth(min: 280, ideal: 320, max: 460)
            }
            .task(id: Request(range: range, span: span, query: query, page: page, revision: live && page == 0 ? model.logRevision : 0)) {
                await reload()
            }
            .task(id: model.logRevision) { saved = await model.savedLogFilters() }
            .onChange(of: range) { page = 0 }
            .onChange(of: span) { page = 0 }
            .onChange(of: query) { page = 0 }
            .alert("Save Filter", isPresented: $naming) {
                TextField("Name", text: $filterName)
                Button("Save") {
                    let name = filterName.trimmingCharacters(in: .whitespaces)
                    if !name.isEmpty { model.saveLogFilter(named: name, query) }
                }
                Button("Cancel", role: .cancel) {}
            }
            .confirmationDialog("Clear the connection history?", isPresented: $confirmClear, titleVisibility: .visible) {
                Button("Clear History", role: .destructive) {
                    model.clearHistory()
                    page = 0
                }
                Button("Cancel", role: .cancel) {}
            } message: { Text("This removes the log, the recorded connections and the traffic history. This can’t be undone.") }
            .sheet(item: Binding(get: { virusTotalTarget.map(VirusTotalRequest.init) }, set: { virusTotalTarget = $0?.text })) {
                VirusTotalSheet(initial: $0.text)
            }
            .alert("Could not read the log", isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
                Button("OK") {}
            } message: { Text(problem ?? "") }
    }

    private var subtitle: String {
        let count = "\(Formatting.count(entries.count)) \(entries.count == 1 ? "entry" : "entries")"
        return page == 0 && entries.count < Self.pageSize ? count : "Page \(page + 1), \(count)"
    }

    private func reload() async {
        do {
            entries = try await model.logEntries(query, range: range.seconds, span: range == .custom ? span : nil, limit: Self.pageSize, offset: page * Self.pageSize)
        } catch {
            if !Task.isCancelled { problem = error.localizedDescription }
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            Picker("Range", selection: $range) {
                ForEach(Range.allCases, id: \.self) { Text($0.rawValue).tag($0) }
            }
            if range == .custom { TimeSpanButton(span: $span) }
            Picker("Action", selection: $query.action) {
                Text("All").tag(RuleAction?.none)
                Text("Allowed").tag(RuleAction?.some(.allow))
                Text("Blocked").tag(RuleAction?.some(.deny))
            }
            .pickerStyle(.segmented)
            Menu("Filters", systemImage: "line.3.horizontal.decrease.circle") {
                ForEach(saved) { filter in
                    Button(filter.name) { query = filter.query }
                }
                if !saved.isEmpty { Divider() }
                Button("Save Current Filter…") { filterName = ""; naming = true }
                    .disabled(query == LogQuery())
                Button("Show Everything") { query = LogQuery() }
                    .disabled(query == LogQuery())
                if !saved.isEmpty {
                    Menu("Delete Filter") {
                        ForEach(saved) { filter in Button(filter.name) { model.deleteLogFilter(named: filter.name) } }
                    }
                }
            }
                .help("Saved filters: apply, save or remove")
        }
        ToolbarItemGroup {
            Button("Newer", systemImage: "chevron.left") { page -= 1 }.disabled(page == 0)
                .help("Show newer entries")
            Button("Older", systemImage: "chevron.right") { page += 1 }.disabled(entries.count < Self.pageSize)
                .help("Show older entries")
            Toggle("Live", systemImage: "dot.radiowaves.left.and.right", isOn: $live).help("Follow new entries")
            Button("Refresh", systemImage: "arrow.clockwise") { Task { await reload() } }
                .keyboardShortcut("r", modifiers: .command)
                .help("Read the log again")
            Button("Export CSV…", systemImage: "square.and.arrow.up") { export() }.disabled(entries.isEmpty)
                .help("Save the listed entries as a CSV file")
            Button("Size Columns to Fit", systemImage: "arrow.left.and.right.text.vertical") { fitRequest += 1 }
                .disabled(entries.isEmpty)
                .help("Resize the shown columns to fit their titles and contents")
            Button("Print…", systemImage: "printer") { printEntries() }.disabled(entries.isEmpty)
                .help("Print the listed entries")
            Button("Clear History…", systemImage: "trash") { confirmClear = true }
                .help("Delete the recorded history")
            Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help("Show or hide details of the selected entry")
        }
    }

    private var columns: Binding<TableColumnCustomization<LogEntry>> {
        Binding(get: { Self.customization(from: storedColumns) },
                set: { storedColumns = (try? JSONEncoder().encode($0)) ?? Data() })
    }

    private static func customization(from data: Data) -> TableColumnCustomization<LogEntry> {
        (try? JSONDecoder().decode(TableColumnCustomization<LogEntry>.self, from: data)) ?? .init()
    }

    @TableColumnBuilder<LogEntry, Never>
    private var hiddenColumns: some TableColumnContent<LogEntry, Never> {
        fieldColumns
        processColumns
    }

    @TableColumnBuilder<LogEntry, Never>
    private var fieldColumns: some TableColumnContent<LogEntry, Never> {
        hiddenColumn("Address", .address)
        hiddenColumn("Protocol", .transport)
        hiddenColumn("Interface", .interface)
        hiddenColumn("Country", .country)
        textColumn("Network Owner", id: "owner", ideal: 160)
        textColumn("Reputation", id: "reputation", ideal: 80)
    }

    @TableColumnBuilder<LogEntry, Never>
    private var processColumns: some TableColumnContent<LogEntry, Never> {
        textColumn("Local Port", id: "localPort", ideal: 70)
        textColumn("Started By", id: "startedBy", ideal: 120)
        textColumn("PID", id: "pid", ideal: 60)
        textColumn("User", id: "user", ideal: 90)
        textColumn("Bundle ID", id: "bundleID", ideal: 180)
        textColumn("Signature", id: "signature", ideal: 200)
        textColumn("Path", id: "path", ideal: 260)
    }

    private func textColumn(_ title: String, id: String, ideal: CGFloat) -> some TableColumnContent<LogEntry, Never> {
        TableColumn(title) { (entry: LogEntry) in
            let text = value(of: id, in: entry)
            Text(text).lineLimit(1).truncationMode(.middle).help(text)
                .contextMenu {
                    Button("Copy Cell") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(text, forType: .string)
                    }
                }
        }
        .width(min: 44, ideal: ideal)
        .customizationID(id)
        .defaultVisibility(.hidden)
    }

    private func hiddenColumn(_ title: String, _ field: LogField) -> some TableColumnContent<LogEntry, Never> {
        TableColumn(title) { (entry: LogEntry) in
            Text(entry.displayValue(of: field)).lineLimit(1).cellMenu(for: entry, field: field, query: $query, onVirusTotal: { virusTotalTarget = $0 })
        }
        .width(min: 60, ideal: 100)
        .customizationID(field.rawValue)
        .defaultVisibility(.hidden)
    }

    private static let columnList: [(id: String, title: String, hidden: Bool)] = [
        ("time", "Time", false), ("action", "Action", false), ("application", "Application", false),
        ("destination", "Destination", false), ("port", "Port", false), ("direction", "Direction", false),
        ("reason", "Reason", false), ("ruleID", "Rule ID", false), (LogField.address.rawValue, "Address", true),
        (LogField.transport.rawValue, "Protocol", true), (LogField.interface.rawValue, "Interface", true),
        (LogField.country.rawValue, "Country", true), ("owner", "Network Owner", true), ("reputation", "Reputation", true),
        ("localPort", "Local Port", true), ("startedBy", "Started By", true), ("pid", "PID", true), ("user", "User", true), ("bundleID", "Bundle ID", true),
        ("signature", "Signature", true), ("path", "Path", true),
    ]

    private func value(of id: String, in entry: LogEntry) -> String {
        switch id {
        case "time": entry.at.formatted(date: .abbreviated, time: .standard)
        case "action": entry.action == .allow ? "Allowed" : "Blocked"
        case "application": entry.appName
        case "destination": entry.host
        case "port": PortServices.display(entry.port)
        case "direction": entry.direction.title
        case "reason": entry.reason
        case "ruleID": entry.ruleID.map { String($0.uuidString.prefix(8)) } ?? ""
        case LogField.address.rawValue: entry.ip
        case LogField.transport.rawValue: entry.transport.title
        case LogField.interface.rawValue: entry.interface
        case LogField.country.rawValue: entry.country
        case "owner": model.ownerDatabase.owner(ip: entry.ip)?.organization ?? ""
        case "reputation":
            [ThreatIntelVerdict.Status.malicious, .suspicious, .clean]
                .first(where: model.reputationAnswers(forIP: entry.ip).map(\.status).contains)?.rawValue.capitalized ?? ""
        case "localPort": entry.localPort == 0 ? "" : String(entry.localPort)
        case "pid": entry.pid == 0 ? "" : String(entry.pid)
        case "user": entry.userID.map { id in getpwuid(id).map { String(cString: $0.pointee.pw_name) } ?? String(id) } ?? ""
        case "bundleID": entry.bundleID
        case "signature": entry.signature
        case "path": entry.path
        case "startedBy": entry.startedByName
        default: ""
        }
    }

    private func printEntries() {
        let customization = Self.customization(from: storedColumns)
        let shown = Self.columnList.filter { column in
            let visibility = customization[visibility: column.id]
            return visibility == .visible || (visibility == .automatic && !column.hidden)
        }
        PrintableTable.print([PrintableTable(title: "eNGF Connection Log, \(range == .custom ? TimeSpan.text(span) : range.rawValue)",
                                             headers: shown.map(\.title), rows: entries.map { entry in shown.map { value(of: $0.id, in: entry) } })])
    }

    private func content(of title: String) -> ColumnFit.Content? {
        guard let column = Self.columnList.first(where: { $0.title == title }) else { return nil }
        return (entries.map { value(of: column.id, in: $0) }, column.id == "action" ? 22 : 0)
    }

    private var table: some View {
        Table(entries, selection: $selection, columnCustomization: columns) {
            TableColumn("Time") { entry in
                Text(entry.at, format: .dateTime.month().day().hour().minute().second()).monospacedDigit()
                    .cellMenu(for: entry, field: nil, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(min: 110, ideal: 130)
            .customizationID("time")
            TableColumn("Action") { entry in
                Label(entry.action == .allow ? "Allowed" : "Blocked", systemImage: entry.action.symbolName)
                    .foregroundStyle(entry.action == .allow ? Color.green : Color.red)
                    .cellMenu(for: entry, field: nil, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(90)
            .customizationID("action")
            TableColumn("Application") { entry in
                Text(entry.appName).lineLimit(1).cellMenu(for: entry, field: .application, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(min: 100, ideal: 150)
            .customizationID("application")
            TableColumn("Destination") { entry in
                Text(entry.host).lineLimit(1).help(entry.ip).cellMenu(for: entry, field: .host, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(min: 160, ideal: 240)
            .customizationID("destination")
            TableColumn("Port") { entry in
                Text(PortServices.display(entry.port)).lineLimit(1).cellMenu(for: entry, field: .port, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(min: 60, ideal: 100)
            .customizationID("port")
            TableColumn("Direction") { entry in
                Text(entry.direction.title).cellMenu(for: entry, field: .direction, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(70)
            .customizationID("direction")
            TableColumn("Reason") { entry in
                Text(entry.reason).lineLimit(1).help(entry.reason).cellMenu(for: entry, field: .reason, query: $query, onVirusTotal: { virusTotalTarget = $0 })
            }
            .width(min: 120, ideal: 220)
            .customizationID("reason")
            TableColumn("Rule ID") { entry in
                LogRuleIDCell(id: entry.ruleID).environment(model)
            }
            .width(min: 66, ideal: 76)
            .customizationID("ruleID")
            hiddenColumns
        }
        .fitsColumns(all: fitRequest, content(of:))
        .safeAreaInset(edge: .top, spacing: 0) {
            if !query.criteria.isEmpty { criteriaBar }
        }
        .overlay {
            if entries.isEmpty { ContentUnavailableView("No Entries", systemImage: "list.bullet.rectangle") }
        }
    }

    private var criteriaBar: some View {
        HStack(spacing: Theme.Spacing.s) {
            ForEach(query.criteria) { criterion in
                Button { query = query.removing(criterion) } label: {
                    HStack(spacing: 4) {
                        Text("\(criterion.field.title): \(criterion.value)").lineLimit(1)
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                    }
                    .font(.callout)
                    .padding(.horizontal, 8).padding(.vertical, 3)
                    .background(.quaternary, in: Capsule())
                }
                .buttonStyle(.plain)
                .help("Remove this filter")
                .accessibilityLabel("Remove filter \(criterion.field.title) \(criterion.value)")
            }
            Spacer()
        }
        .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.xs)
        .background(.bar)
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "eNGF-log.csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(LogEntry.csv(entries).utf8).write(to: url, options: .atomic)
        } catch {
            problem = error.localizedDescription
        }
    }
}

private struct LogRuleIDCell: View {
    @Environment(AppModel.self) private var model
    let id: UUID?

    var body: some View {
        if let id {
            let text = String(id.uuidString.prefix(8))
            if let rule = model.rule(id: id) {
                Button(text) { model.showRule(id) }
                    .buttonStyle(.link).monospaced()
                    .help(model.ruleSentence(rule))
                    .accessibilityLabel("Show rule \(text)")
            } else {
                Text(text).monospaced().foregroundStyle(.secondary).help("This rule no longer exists")
            }
        }
    }
}

struct LogEntryInspector: View {
    @Environment(AppModel.self) private var model
    let entry: LogEntry?
    var onFilter: (LogField, String) -> Void = { _, _ in }
    var onAlso: (LogField, String) -> Void = { _, _ in }

    private func row(_ title: String, _ field: LogField, in entry: LogEntry) -> some View {
        LabeledContent(title) { Text(entry.displayValue(of: field)).textSelection(.enabled) }
            .contextMenu {
                Button("Show Only \(field.title) “\(entry.displayValue(of: field))”") { onFilter(field, entry.value(of: field)) }
                Button("Also Show \(field.title) “\(entry.displayValue(of: field))”") { onAlso(field, entry.value(of: field)) }
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(entry.displayValue(of: field), forType: .string)
                }
            }
    }

    var body: some View {
        if let entry {
            Form {
                Section("Entry") {
                    LabeledContent("Time") { Text(entry.at, format: .dateTime.year().month().day().hour().minute().second()) }
                    LabeledContent("Action", value: entry.action == .allow ? "Allowed" : "Blocked")
                    row("Reason", .reason, in: entry)
                }
                Section("Application") {
                    row("Name", .application, in: entry)
                    LabeledContent("Identifier") { Text(entry.appID).textSelection(.enabled).lineLimit(3) }
                }
                Section("Destination") {
                    row("Host", .host, in: entry)
                    row("Address", .address, in: entry)
                    row("Port", .port, in: entry)
                    row("Protocol", .transport, in: entry)
                    row("Direction", .direction, in: entry)
                    if !entry.interface.isEmpty { row("Interface", .interface, in: entry) }
                    if !entry.country.isEmpty { row("Country", .country, in: entry) }
                }
                Section {
                    if let connection = model.connectionForNewRule(entry) {
                        Button("Create Rule…") { model.presentNewRuleEditor(for: connection) }
                    }
                    Button("Block This Destination") { model.blockHost(entry.host) }
                    if let connection = model.connection(for: entry) { TemporaryConnectionMenu(model: model, connection: connection) }
                    Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                    Button("Capture Packets…") { model.draftCapture(ip: entry.ip, port: entry.port) }
                        .disabled(IPAddress(entry.ip) == nil)
                    Button("Copy") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(LogEntry.csv([entry]), forType: .string)
                    }
                }
            }
            .formStyle(.grouped)
        } else {
            ContentUnavailableView("No Entry Selected", systemImage: "sidebar.trailing")
        }
    }
}

private struct LogCellMenu: ViewModifier {
    @Environment(AppModel.self) private var model
    let entry: LogEntry
    let field: LogField?
    @Binding var query: LogQuery
    let onVirusTotal: (String) -> Void

    func body(content: Content) -> some View {
        content
        .contextMenu {
            if let field {
                let value = entry.value(of: field)
                let shown = entry.displayValue(of: field)
                Button("Show Only \(field.title) “\(shown)”") { query = query.filtering(field, to: value) }
                    .disabled(query.values(of: field) == [value])
                Button("Also Show \(field.title) “\(shown)”") { query = query.including(field, value) }
                    .disabled(query.values(of: field).isEmpty || query.values(of: field).contains(value))
            } else {
                Button(entry.action == .allow ? "Show Only Allowed" : "Show Only Blocked") { query.action = entry.action }
                    .disabled(query.action == entry.action)
            }
            Divider()
            Button("Copy Cell") { copy(field.map { entry.displayValue(of: $0) } ?? entry.at.formatted(.iso8601)) }
            Button("Copy Row") { copy(LogEntry.csv([entry])) }
            if let connection = model.connectionForNewRule(entry) {
                Divider()
                Button("Create Rule…") { model.presentNewRuleEditor(for: connection) }
            }
            if let connection = model.connection(for: entry) {
                Divider()
                TemporaryConnectionMenu(model: model, connection: connection)
            }
            if field == .host || field == .address {
                Divider()
                Button("Block This Destination") { model.blockHost(entry.host) }
                Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                if model.virusTotalReady {
                    Button("Check at VirusTotal…") { onVirusTotal(field == .host ? entry.host : entry.ip) }
                }
            }
        }
    }

    private func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}

private extension View {
    func cellMenu(for entry: LogEntry, field: LogField?, query: Binding<LogQuery>, onVirusTotal: @escaping (String) -> Void) -> some View {
        modifier(LogCellMenu(entry: entry, field: field, query: query, onVirusTotal: onVirusTotal))
    }
}
