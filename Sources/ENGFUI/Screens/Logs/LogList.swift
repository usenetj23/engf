import Foundation
import ENGFCore

nonisolated struct LogRow: Identifiable {
    let id: Int64
    var entry: LogEntry?

    subscript(sorted order: LogIndex.Order) -> Int64 { id }

    static func comparator(_ order: LogIndex.Order, _ direction: SortOrder = .forward) -> KeyPathComparator<LogRow> {
        KeyPathComparator(\LogRow[sorted: order], order: direction)
    }

    static func order(of comparators: [KeyPathComparator<LogRow>]) -> (LogIndex.Order, ascending: Bool) {
        guard let first = comparators.first, let order = LogIndex.Order.allCases.first(where: { \LogRow[sorted: $0] == first.keyPath }) else { return (.time, false) }
        return (order, first.order == .forward)
    }
}

@Observable final class LogList {
    private(set) var isLoaded = false
    private var ids: [Int64] = []
    private var revision = 0
    @ObservationIgnored private let index = LogIndex()
    @ObservationIgnored private var refreshed: Date?

    var count: Int { ids.count }

    var source: OutlineSource<LogRow> {
        let ids = ids, index = index
        return OutlineSource(count: ids.count, revision: revision, row: { LogRow(id: ids[$0], entry: index.entry(ids[$0])) }, index: ids.firstIndex(of:))
    }

    func entry(_ id: Int64) -> LogEntry? {
        _ = revision
        return index.entry(id)
    }

    func entries(_ limit: Int) -> [LogEntry] { ids.prefix(limit).compactMap(index.entry) }

    func show(_ query: LogQuery, interval: (since: Date, until: Date), order: LogIndex.Order, ascending: Bool, from model: AppModel) async throws {
        let start = Date()
        try await model.refresh(index, last: refreshed)
        refreshed = start
        let index = index
        let found = await Task.detached(priority: .userInitiated) {
            index.select(query, since: interval.since, until: interval.until, order: order, ascending: ascending).ids
        }.value
        guard !Task.isCancelled else { return }
        if found != ids {
            ids = found
            revision &+= 1
        }
        isLoaded = true
    }

    func writeCSV(to url: URL) async throws {
        let ids = ids, index = index
        try await Task.detached(priority: .userInitiated) {
            var data = Data(LogEntry.csv([]).utf8)
            for start in stride(from: 0, to: ids.count, by: 1_000) {
                data.append(contentsOf: LogEntry.csv(ids[start..<min(ids.count, start + 1_000)].compactMap(index.entry), header: false).utf8)
            }
            try data.write(to: url, options: .atomic)
        }.value
    }
}
