import Foundation

public enum LogStream {
    public static let start: Int64 = -1
    public static let pageSize = 1_000

    public static func poll(store: Store, after: Int64, limit: Int = ControlRequest.maximumLogEntries) async throws -> (csv: String, cursor: Int64) {
        let newest = try await store.latestLogSeq()
        if after < 0 { return (ControlOutput.log([]), newest) }
        var cursor = newest < after ? 0 : after
        var entries: [LogEntry] = []
        while entries.count < limit {
            let page = try await store.logEntries(after: cursor, limit: min(pageSize, limit - entries.count))
            guard let last = page.last else { break }
            entries += page
            cursor = last.id
        }
        return (ControlOutput.log(entries, header: false), entries.isEmpty ? newest : cursor)
    }
}
