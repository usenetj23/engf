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
    @State private var selection: LogEvent.ID?
    @State private var showInspector = true

    static let sourceLimit = 1000
    private static let auditReadLimit = 5000

    private struct Request: Hashable {
        var category: LogCategory
        var scope: LogScope
        var revision: Int
    }

    var body: some View {
        Table(events, selection: $selection) {
            TableColumn("Time") { event in
                Text(event.time, format: .dateTime.month().day().hour().minute().second()).monospacedDigit()
            }
            .width(min: 110, ideal: 130)
            TableColumn("Source") { event in Label(event.source.title, systemImage: event.source.symbol) }
                .width(min: 100, ideal: 120)
            TableColumn("Event") { event in
                Text(event.title).lineLimit(1).foregroundStyle(color(of: event))
            }
            .width(min: 90, ideal: 130)
            TableColumn("Subject") { event in
                Text(event.subject).lineLimit(1).truncationMode(.middle).help(event.subject)
            }
            .width(min: 160, ideal: 300)
            TableColumn("Detail") { event in
                Text(event.detail).lineLimit(1).truncationMode(.middle).help(event.detail)
            }
            .width(min: 120, ideal: 260)
        }
        .overlay {
            if events.isEmpty && loaded { ContentUnavailableView(emptyTitle, systemImage: category.symbol) }
        }
        .contextMenu(forSelectionType: LogEvent.ID.self) { ids in
            menu(for: ids)
        }
        .toolbar {
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide details of the selected entry")
            }
        }
        .inspector(isPresented: $showInspector) {
            LogEventInspector(event: events.first { $0.id == selection })
                .inspectorColumnWidth(min: 280, ideal: 320, max: 460)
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

    private func color(of event: LogEvent) -> Color {
        switch event.source {
        case .connection: event.title == "Blocked" ? .red : .green
        case .finding: event.title == AlertSeverity.critical.title ? .red : event.title == AlertSeverity.warning.title ? .orange : .secondary
        case .configuration: .primary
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
