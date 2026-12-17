import SwiftUI
import AppKit
import ENGFCore

struct LogEventsView: View {
    @Environment(AppModel.self) private var model
    let category: LogCategory
    @Binding var scope: LogScope
    @State private var events: [LogEvent] = []
    @State private var capped = false
    @State private var loaded = false
    @State private var selection: Set<LogEvent.ID> = []
    @State private var sortOrder: [KeyPathComparator<LogEvent>] = []
    @AppStorage("engf.logevents.columnLayout") private var storedColumns = Data()
    @State private var showInspector = true

    static let sourceLimit = 1000
    private static let auditReadLimit = 5000

    private struct Request: Hashable {
        var category: LogCategory
        var scope: LogScope
        var revision: Int
    }

    var body: some View {
        OutlineTable(rows: sortOrder.isEmpty ? events : events.sorted(using: sortOrder), columns: columns, selection: $selection, sortOrder: $sortOrder,
                     layout: $storedColumns.columnLayout(),
                     accessibilityLabel: category.title,
                     style: OutlineStyle(allowsMultipleSelection: true, autoresizing: .noColumnAutoresizing, fillColumn: "subject"),
                     menu: { row in
                         row.map { row in NSHostingMenu(rootView: menu(for: selection.contains(row.id) ? selection : [row.id])) }
                     },
                     open: { _ in showInspector = true })
        .overlay {
            if events.isEmpty && loaded { ContentUnavailableView(emptyTitle, systemImage: category.symbol) }
        }
        .toolbar {
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide details of the selected entry")
            }
        }
        .columnInspector(isPresented: $showInspector, width: InspectorWidth(ideal: 320, max: 460)) {
            LogEventInspector(event: selection.count == 1 ? events.first { selection.contains($0.id) } : nil)
        }
        .navigationSubtitle(subtitle)
        .task(id: Request(category: category, scope: scope, revision: model.logRevision)) { await reload() }
    }

    @ViewBuilder private func menu(for ids: Set<LogEvent.ID>) -> some View {
        let chosen = events.filter { ids.contains($0.id) }
        if let first = chosen.first {
            Button("Copy") { Self.copy(chosen.map(\.text).joined(separator: "\n")) }
            Button("Copy Subject") { Self.copy(chosen.map(\.subject).joined(separator: "\n")) }
            if chosen.count == 1 {
                if let entry = first.entry {
                    Divider()
                    Button("Show Only This Application") { scope.search = entry.appName }
                    Button("Show Only This Host") { scope.search = entry.host }
                    Button("Show in Network Monitor") { model.navigate(to: .networkMonitor, search: entry.host) }
                }
                if let id = first.ruleID, model.rule(id: id) != nil {
                    Divider()
                    Button("Show Rule") { model.showRule(id) }
                }
            }
        }
    }

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }

    private var emptyTitle: String {
        switch category {
        case .alerts: "No Alarms"
        case .configuration: "No Changes"
        default: "No Entries"
        }
    }

    private var subtitle: String {
        let count = "\(Formatting.count(events.count)) \(events.count == 1 ? "entry" : "entries")"
        return capped ? "\(count), newest \(Formatting.count(Self.sourceLimit)) of each kind" : count
    }

    private var columns: [OutlineColumn<LogEvent>] {
        [
            OutlineColumn(id: "time", title: "Time", ideal: 150, min: 110, help: "When it happened", order: KeyPathComparator(\.time)) {
                .text($0.time.formatted(.dateTime.month().day().hour().minute().second()))
            },
            OutlineColumn(id: "source", title: "Source", ideal: 120, min: 90, order: KeyPathComparator(\.source.title)) {
                CellContent(parts: [.symbol($0.source.symbol, color: .secondaryLabelColor), .text($0.source.title)])
            },
            OutlineColumn(id: "event", title: "Event", ideal: 130, min: 80, order: KeyPathComparator(\.title)) { .text($0.title, color: Self.color(of: $0)) },
            OutlineColumn(id: "subject", title: "Subject", ideal: 300, min: 160, order: KeyPathComparator(\.subject)) {
                CellContent(parts: [.text($0.subject)], truncatesMiddle: true, help: $0.subject)
            },
            OutlineColumn(id: "detail", title: "Detail", ideal: 260, min: 120, order: KeyPathComparator(\.detail)) {
                CellContent(parts: $0.detail.isEmpty ? [] : [.text($0.detail)], truncatesMiddle: true, help: $0.detail)
            },
        ]
    }

    private static func color(of event: LogEvent) -> NSColor {
        switch event.source {
        case .connection: NSColor(event.title == "Blocked" ? Theme.denied : Theme.allowed)
        case .finding: event.severity.map { $0 == .info ? .secondaryLabelColor : NSColor($0.color) } ?? .secondaryLabelColor
        case .configuration: .labelColor
        }
    }

    private func reload() async {
        let (since, until) = scope.interval
        var found: [LogEvent] = []
        var reachedLimit = false
        if category == .all || category == .inspection {
            var query = LogQuery(text: scope.search)
            query.droppedByInspection = category == .inspection
            let span = scope.range == .custom ? scope.span : nil
            if let entries = try? await model.logEntries(query, range: scope.range.seconds, span: span, limit: Self.sourceLimit) {
                found += entries.map(LogEvent.init)
                reachedLimit = reachedLimit || entries.count == Self.sourceLimit
            }
        }
        if category != .connections {
            let records = await model.auditRecords(since: since, until: until, limit: Self.auditReadLimit)
            let lookup: (UUID) -> String? = { id in model.rule(id: id).map(model.ruleSentence) }
            var audit: [LogEvent] = []
            switch category {
            case .all: audit = records.compactMap { LogEvent(finding: $0) ?? LogEvent(configuration: $0, ruleText: lookup) }
            case .alerts: audit = records.compactMap { LogEvent(finding: $0) }
            case .inspection: audit = records.compactMap { LogEvent(finding: $0) }.filter { $0.kind.map(LogEvent.inspectionKinds.contains) ?? false }
            case .configuration: audit = records.compactMap { LogEvent(configuration: $0, ruleText: lookup) }
            default: break
            }
            audit = audit.filter { $0.matches(scope.search) }
            reachedLimit = reachedLimit || audit.count > Self.sourceLimit
            found += audit.prefix(Self.sourceLimit)
        }
        guard !Task.isCancelled else { return }
        events = LogEvent.newestFirst(found)
        capped = reachedLimit
        loaded = true
    }
}

struct LogEventInspector: View {
    @Environment(AppModel.self) private var model
    let event: LogEvent?

    var body: some View {
        if let event {
            if let entry = event.entry {
                LogEntryInspector(entry: entry)
            } else {
                Form {
                    Section(event.source.title) {
                        LabeledContent("Time") { Text(event.time, format: .dateTime.year().month().day().hour().minute().second()) }
                        ForEach(Array(event.facts.enumerated()), id: \.offset) { _, fact in
                            LabeledContent(fact.title) { Text(fact.value).textSelection(.enabled) }
                        }
                    }
                    if !event.fullDetail.isEmpty {
                        Section("Detail") {
                            Text(event.fullDetail).font(.callout.monospaced()).textSelection(.enabled)
                        }
                    }
                    Section {
                        if let id = event.ruleID, model.rule(id: id) != nil {
                            Button("Show Rule") { model.showRule(id) }
                        }
                        Button("Copy") { LogEventsView.copy(event.text) }
                    }
                }
                .formStyle(.grouped)
            }
        } else {
            ContentUnavailableView("No Entry Selected", systemImage: "sidebar.trailing")
        }
    }
}
