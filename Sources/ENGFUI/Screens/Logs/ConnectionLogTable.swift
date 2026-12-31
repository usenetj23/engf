import SwiftUI
import AppKit
import UniformTypeIdentifiers
import ENGFCore

struct ConnectionLogTable: View {
    @Environment(AppModel.self) private var model
    @Binding var scope: LogScope
    let preset: LogQuery
    @AppStorage("engf.log.columnLayout") private var storedColumns = Data()
    @State private var query = LogQuery()
    @State private var live = true
    @State private var fitRequest = 0
    @State private var list = LogList()
    @State private var sortOrder = [LogRow.comparator(.time, .reverse)]
    @State private var selection: LogEntry.ID?
    @State private var showInspector = true
    @State private var saved: [SavedLogFilter] = []
    @State private var naming = false
    @State private var filterName = ""
    @State private var confirmClear = false
    @State private var problem: String?
    @State private var virusTotalTarget: String?

    private static let formerColumnsKey = "engf.log.columns"
    static let printLimit = 1_000

    init(scope: Binding<LogScope>, preset: LogQuery = LogQuery()) {
        _scope = scope
        self.preset = preset
    }

    private var effective: LogQuery {
        var result = query
        result.text = scope.search
        if let action = preset.action { result.action = action }
        result.routed = preset.routed
        result.droppedByInspection = preset.droppedByInspection
        return result.applying(model.viewScope)
    }

    private var saveable: LogQuery {
        var result = query
        result.text = scope.search
        return result
    }

    private var isUnfiltered: Bool { query == LogQuery() && scope.search.isEmpty }

    private var selected: LogEntry? { selection.flatMap(list.entry) }

    private struct Request: Hashable {
        var scope: LogScope
        var query: LogQuery
        var sortOrder: [KeyPathComparator<LogRow>]
        var revision: Int
        var viewScope: ViewScope
    }

    var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        table
            .navigationSubtitle(subtitle)
            .toolbar { toolbar }
            .columnInspector(isPresented: $showInspector, width: .wide) {
                LogEntryInspector(entry: selected, onFilter: { query = query.filtering($0, to: $1) }, onAlso: { query = query.including($0, $1) })
            }
            .task(id: Request(scope: scope, query: effective, sortOrder: sortOrder, revision: live ? model.logRevision : 0, viewScope: model.viewScope)) {
                await reload()
            }
            .task(id: model.logRevision) { saved = await model.savedLogFilters() }
            .alert(tr("Save Filter"), isPresented: $naming) {
                TextField(tr("Name"), text: $filterName)
                Button(tr("Save")) {
                    let name = filterName.trimmingCharacters(in: .whitespaces)
                    if !name.isEmpty { model.saveLogFilter(named: name, saveable) }
                }
                Button(tr("Cancel"), role: .cancel) {}
            }
            .confirmationDialog(tr("Clear the connection history?"), isPresented: $confirmClear, titleVisibility: .visible) {
                Button(tr("Clear History"), role: .destructive) {
                    model.clearHistory()
                }
                Button(tr("Cancel"), role: .cancel) {}
            } message: { Text(tr("This removes the log, the recorded connections and the traffic history. This can’t be undone.")) }
            .sheet(item: Binding(get: { virusTotalTarget.map(VirusTotalRequest.init) }, set: { virusTotalTarget = $0?.text })) {
                VirusTotalSheet(initial: $0.text)
            }
            .alert(tr("Could not read the log"), isPresented: Binding(get: { problem != nil }, set: { if !$0 { problem = nil } })) {
                Button(tr("OK")) {}
            } message: { Text(problem ?? "") }
    }

    private var subtitle: String {
        model.viewScope.subtitle(tr("\(list.count) entries"))
    }

    private func reload() async {
        do {
            let (order, ascending) = LogRow.order(of: sortOrder)
            try await list.show(effective, interval: model.logInterval(range: scope.range.seconds, span: scope.range == .custom ? scope.span : nil, notBefore: model.viewScope.notBefore()),
                                order: order, ascending: ascending, from: model)
        } catch {
            if !Task.isCancelled { problem = error.localizedDescription }
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            if preset.action == nil {
                Picker(tr("Action"), selection: $query.action) {
                    Text(tr("All")).tag(RuleAction?.none)
                    Text(tr("Allowed")).tag(RuleAction?.some(.allow))
                    Text(tr("Blocked")).tag(RuleAction?.some(.deny))
                }
                .pickerStyle(.segmented)
            }
            Menu(tr("Filters"), systemImage: "line.3.horizontal.decrease.circle") {
                ForEach(saved) { filter in
                    Button(filter.name) { apply(filter.query) }
                }
                if !saved.isEmpty { Divider() }
                Button(tr("Save Current Filter…")) { filterName = ""; naming = true }
                    .disabled(isUnfiltered)
                Button(tr("Show Everything")) { apply(LogQuery()) }
                    .disabled(isUnfiltered)
                if !saved.isEmpty {
                    Menu(tr("Delete Filter")) {
                        ForEach(saved) { filter in Button(filter.name) { model.deleteLogFilter(named: filter.name) } }
                    }
                }
            }
                .help(tr("Saved filters: apply, save or remove"))
        }
        ToolbarItemGroup {
            Toggle(tr("Live"), systemImage: "dot.radiowaves.left.and.right", isOn: $live).help(tr("Follow new entries"))
            Button(tr("Export CSV…"), systemImage: "square.and.arrow.up") { export() }.disabled(list.count == 0)
                .help(tr("Save the listed entries as a CSV file"))
            Button(tr("Size Columns to Fit"), systemImage: "arrow.left.and.right.text.vertical") { fitRequest += 1 }
                .disabled(list.count == 0)
                .help(tr("Resize the shown columns to fit their titles and contents"))
            Button(tr("Print…"), systemImage: "printer") { printEntries() }.disabled(list.count == 0)
                .help(tr("Print the first \(Self.printLimit) listed entries"))
            Button(tr("Clear History…"), systemImage: "trash") { confirmClear = true }
                .help(tr("Delete the recorded history"))
            Button(tr("Inspector"), systemImage: "sidebar.trailing") { showInspector.toggle() }
                .help(tr("Show or hide details of the selected entry"))
        }
    }

    private func apply(_ filter: LogQuery) {
        scope.search = filter.text
        var rest = filter
        rest.text = ""
        query = rest
    }

    private var layout: Binding<ColumnLayout> { $storedColumns.columnLayout(former: Self.formerColumnsKey) }

    private func printEntries() {
        let columns = LogColumns(model: model), layout = layout.wrappedValue
        let byID = Dictionary(columns.all.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let shown = layout.arranged(columns.all.map(\.id)).compactMap { byID[$0] }.filter { layout.shown[$0.id] ?? $0.isShownByDefault }
        PrintableTable.print([PrintableTable(title: tr("eNGF Connection Log, \(scope.rangeText)"),
                                             headers: shown.map(\.title), rows: list.entries(Self.printLimit).map { entry in shown.map { columns.text($0.id, entry) } })])
    }

    private var table: some View {
        let columns = LogColumns(model: model)
        return VStack(spacing: 0) {
            if !query.criteria.isEmpty { criteriaBar }
            OutlineTable(source: list.source, columns: columns.all, selection: $selection.asSet(), sortOrder: $sortOrder, layout: layout, fitRequest: fitRequest,
                         accessibilityLabel: tr("Connection log"), style: OutlineStyle(autoresizing: .noColumnAutoresizing, fillColumn: "reason"),
                         cellMenu: { row, column in
                             row.entry.map { entry in
                                 NSHostingMenu(rootView: LogCellMenu(entry: entry, field: LogColumns.field(of: column), text: columns.text(column, entry), query: $query,
                                                                     onVirusTotal: { virusTotalTarget = $0 }).environment(model))
                             }
                         },
                         open: { _ in showInspector = true },
                         perform: { _, row in if let id = row.entry?.ruleID { model.showRule(id) } })
        }
        .overlay {
            if !list.isLoaded {
                ProgressView()
            } else if list.count == 0 {
                ContentUnavailableView(tr("No Entries"), systemImage: "list.bullet.rectangle")
            }
        }
    }

    private var criteriaBar: some View {
        HStack(spacing: Theme.Spacing.s) {
            ForEach(query.criteria) { criterion in
                Button { query = query.removing(criterion) } label: {
                    HStack(spacing: Theme.Spacing.xs) {
                        Text("\(criterion.field.title): \(shown(criterion.value))").lineLimit(1)
                        Image(systemName: "xmark.circle.fill").foregroundStyle(.secondary)
                    }
                    .font(.callout)
                    .padding(.horizontal, Theme.Spacing.s).padding(.vertical, Theme.Spacing.chipY)
                    .background(.quaternary, in: Capsule())
                }
                .buttonStyle(.plain)
                .help(tr("Remove this filter"))
                .accessibilityLabel(tr("Remove filter \(criterion.field.title) \(shown(criterion.value))"))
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
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        Task {
            do { try await list.writeCSV(to: url) } catch { problem = error.localizedDescription }
        }
    }
}
