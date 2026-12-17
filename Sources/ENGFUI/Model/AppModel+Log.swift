import Foundation
import ENGFCore

extension AppModel {
    public static let logWindowID = "connection-log"

    public func showLogs(_ category: LogCategory = .all) {
        requestedLogCategory = category
        openWindow(id: Self.logWindowID)
    }

    func auditRecords(since: Date, until: Date, limit: Int) async -> [AuditLog.Record] {
        guard let auditLog else { return [] }
        return await Task.detached { auditLog.entries(since: since, until: until, limit: limit) }.value
    }

    func logEntries(_ query: LogQuery, range: TimeInterval?, span: DateInterval? = nil, notBefore: Date? = nil, limit: Int = 1000, offset: Int = 0) async throws -> [LogEntry] {
        flushDirtyState()
        await withCheckedContinuation { persist(.barrier($0)) }
        let (since, until) = logInterval(range: range, span: span, notBefore: notBefore)
        return try await store.logEntries(query, since: since, until: until, limit: limit, offset: offset)
    }

    func logInterval(range: TimeInterval?, span: DateInterval?, notBefore: Date?) -> (since: Date, until: Date) {
        (max(span?.start ?? range.map { Date().addingTimeInterval(-$0) } ?? .distantPast, notBefore ?? .distantPast), span?.end ?? .distantFuture)
    }

    func refresh(_ index: LogIndex, last: Date?) async throws {
        flushDirtyState()
        await withCheckedContinuation { persist(.barrier($0)) }
        try await store.refresh(index, last: last)
    }

    func savedLogFilters() async -> [SavedLogFilter] {
        guard let text = try? await store.setting(StoreKey.logFilters), let data = text.data(using: .utf8) else { return [] }
        return (try? JSONDecoder().decode([SavedLogFilter].self, from: data)) ?? []
    }

    func saveLogFilter(named name: String, _ query: LogQuery) {
        changeLogFilters { $0.removeAll { $0.name == name }; $0.append(SavedLogFilter(name: name, query: query)) }
    }

    func deleteLogFilter(named name: String) {
        changeLogFilters { $0.removeAll { $0.name == name } }
    }

    private func changeLogFilters(_ change: @escaping @MainActor (inout [SavedLogFilter]) -> Void) {
        let previous = logFilterWrite
        logFilterWrite = Task { [weak self] in
            await previous?.value
            guard let self else { return }
            var filters = await savedLogFilters()
            change(&filters)
            filters.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            guard let data = try? JSONEncoder().encode(filters) else { return }
            persist(.setting(StoreKey.logFilters, String(decoding: data, as: UTF8.self)))
            await withCheckedContinuation { persist(.barrier($0)) }
            logRevision &+= 1
        }
    }
}
