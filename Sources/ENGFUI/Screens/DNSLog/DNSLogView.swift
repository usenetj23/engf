import SwiftUI
import ENGFCore

struct DNSLogView: View {
    @Environment(AppModel.self) private var model
    @State private var snapshot: DNSLogSnapshot?
    @State private var loaded = false
    @State private var rows: [DNSLogRow] = []
    @State private var revision = 0
    @State private var selection: DNSLogRow.ID?
    @State private var sortOrder = [KeyPathComparator(\DNSLogRow.time, order: .reverse)]
    @AppStorage("engf.dnslog.columnLayout") private var storedColumns = Data()
    let search: String
    let refresh: Int

    private struct Request: Hashable {
        var entries: [DNSQueryRecord]
        var search: String
        var sortOrder: [KeyPathComparator<DNSLogRow>]
    }

    var body: some View {
        VStack(spacing: 0) {
            if let snapshot {
                resolverTable(snapshot.resolvers)
                Divider()
                queryTable
            } else if loaded {
                ContentUnavailableView(tr("No DNS Log"), systemImage: "network.slash",
                                       description: Text(tr("The filter is not running, or DNS Protection is off.")))
            } else {
                ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .toolbar {
            Button(tr("Clear Lookups"), systemImage: "trash") {
                model.dnsLogClearer?()
                snapshot = DNSLogSnapshot(entries: [], resolvers: [])
            }
            .disabled(snapshot?.entries.isEmpty != false)
            .help(tr("Forget the lookups kept so far"))
        }
        .navigationSubtitle(snapshot.map(Self.subtitle) ?? "")
        .task(id: Request(entries: snapshot?.entries ?? [], search: search, sortOrder: sortOrder)) {
            let entries = snapshot?.entries ?? [], search = search, order = sortOrder
            let found = await Task.detached(priority: .userInitiated) { Self.rows(of: entries, search: search, order: order) }.value
            guard !Task.isCancelled, found != rows else { return }
            rows = found
            revision &+= 1
        }
        .task(id: refresh) {
            while !Task.isCancelled {
                let latest = await model.dnsLogReader?()
                if latest != snapshot { snapshot = latest }
                loaded = true
                try? await Task.sleep(for: .seconds(2))
            }
        }
    }

    @ViewBuilder private func resolverTable(_ counts: [DNSResolverCount]) -> some View {
        if counts.isEmpty {
            Text(tr("No resolver has answered yet")).foregroundStyle(.secondary).padding()
        } else {
            ListTable(counts, name: "dnsResolvers", label: tr("Resolvers"), columns: [
                OutlineColumn(id: "resolver", title: tr("Resolver"), ideal: 300, min: 120, order: KeyPathComparator(\.resolver)) { .text($0.resolver, help: $0.resolver) },
                OutlineColumn(id: "answered", title: tr("Answered"), ideal: 80, isTrailing: true, order: KeyPathComparator(\.answered)) { .number(Formatting.count($0.answered)) },
                OutlineColumn(id: "failed", title: tr("Failed"), ideal: 80, isTrailing: true, order: KeyPathComparator(\.failed)) { .number(Formatting.count($0.failed)) },
                OutlineColumn(id: "average", title: tr("Average"), ideal: 90, isTrailing: true, order: nil) { .number($0.averageMilliseconds.map { tr("\($0) ms") } ?? "") },
            ], fill: "resolver")
            .frame(height: min(CGFloat(counts.count) * 28 + 36, 160))
        }
    }

    private var queryTable: some View {
        let rows = rows
        return OutlineTable(source: OutlineSource(count: rows.count, revision: revision, row: { rows[$0] }, index: { id in rows.firstIndex { $0.id == id } }),
                            columns: Self.columns, selection: $selection.asSet(), sortOrder: $sortOrder,
                            layout: $storedColumns.columnLayout(),
                            accessibilityLabel: tr("DNS lookups"), style: OutlineStyle(autoresizing: .noColumnAutoresizing, fillColumn: "name"))
    }

    private static let columns: [OutlineColumn<DNSLogRow>] = [
        OutlineColumn(id: "time", title: tr("Time"), ideal: 80, min: 70, help: tr("When the name was looked up"), order: KeyPathComparator(\.time)) { .text($0.time.formatted(date: .omitted, time: .standard)) },
        OutlineColumn(id: "name", title: tr("Name"), ideal: 320, min: 120, order: KeyPathComparator(\.name)) { CellContent(parts: [.text($0.name)], truncatesMiddle: true, help: $0.name) },
        OutlineColumn(id: "type", title: tr("Type"), ideal: 60, order: KeyPathComparator(\.type)) { .text($0.type) },
        OutlineColumn(id: "application", title: tr("Application"), ideal: 200, min: 80, help: tr("The application that asked"), order: KeyPathComparator(\.application)) { .text($0.application, help: $0.application) },
        OutlineColumn(id: "result", title: tr("Result"), ideal: 84, min: 60, order: KeyPathComparator(\.result)) { row in
            .text(row.result, help: row.record.wouldBlock.map { tr("Report only: \(shown($0)) would have refused this name. It was answered.") })
        },
        OutlineColumn(id: "resolver", title: tr("Resolver"), ideal: 180, min: 80, order: KeyPathComparator(\.resolver)) { .text($0.resolver, help: $0.resolver) },
        OutlineColumn(id: "milliseconds", title: tr("Time (ms)"), ideal: 70, min: 60, isTrailing: true, order: KeyPathComparator(\.milliseconds)) { .text($0.record.milliseconds.map(String.init) ?? "", isTrailing: true) },
    ]

    nonisolated private static func rows(of entries: [DNSQueryRecord], search: String, order: [KeyPathComparator<DNSLogRow>]) -> [DNSLogRow] {
        let query = search.trimmingCharacters(in: .whitespaces).lowercased()
        return entries.reversed().lazy
            .filter { query.isEmpty || $0.name.lowercased().contains(query) || ($0.application ?? "").lowercased().contains(query) }
            .map(DNSLogRow.init).sorted(using: order)
    }

    static func subtitle(_ snapshot: DNSLogSnapshot) -> String {
        let lookups = snapshot.entries.count
        guard let cache = snapshot.cache, cache.hits + cache.coalesced > 0 else { return tr("\(lookups) lookups") }
        return tr("\(lookups) lookups, \(cache.hits) from cache, \(cache.coalesced) merged")
    }

    nonisolated static func title(_ result: DNSQueryRecord.Result) -> String {
        switch result {
        case .answered: tr("Answered")
        case .blocked: tr("Blocked")
        case .overridden: tr("Overridden")
        case .failed: tr("Failed")
        case .refused: tr("Refused")
        case .cached: tr("Cached")
        }
    }
}

nonisolated struct DNSLogRow: Identifiable, Equatable, Sendable {
    let record: DNSQueryRecord
    let result: String

    init(_ record: DNSQueryRecord) {
        self.record = record
        result = record.wouldBlock == nil ? DNSLogView.title(record.result) : tr("Would block")
    }

    var id: DNSQueryRecord { record }
    var time: Date { record.time }
    var name: String { record.name }
    var type: String { record.type }
    var application: String { record.application ?? "" }
    var resolver: String { record.resolver ?? "" }
    var milliseconds: Int { record.milliseconds ?? -1 }
}

extension DNSResolverCount: Identifiable {
    public var id: String { resolver }
}
