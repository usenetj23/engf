import ENGFRust
import Foundation

public final class SearchHistory {
    private let history = engf_history_new()
    private var names: [String: String] = [:]
    static let writtenPerSearch = 4_000
    static let idleLifetime: Duration = .seconds(60)
    private var lastSearch = ContinuousClock.now

    public init() {}
    deinit { engf_history_free(history) }

    public var count: Int { engf_history_count(history) }

    public func narrowed(_ list: ConnectionList, by query: ConnectionQuery, in context: ConnectionQuery.Context) -> ConnectionList {
        guard let core = query.core, !list.isEmpty else { return list }
        lastSearch = .now
        send(context.resolvedHosts)
        let entries = list.entries, context = Self.bytes(of: context)
        var answers = select(core, entries, context)
        let unknown = answers.indices.filter { answers[$0] == UInt8(ENGF_HISTORY_UNKNOWN) }
        if !unknown.isEmpty {
            let unknown = unknown.prefix(Self.writtenPerSearch)
            let missing = unknown.map { entries[entries.startIndex + $0] }
            for entry in missing { put(entry) }
            let again = select(core, missing[...], context)
            for (index, answer) in zip(unknown, again) { answers[index] = answer }
        }
        var kept: [ConnectionList.Entry] = []
        kept.reserveCapacity(entries.count)
        for (entry, answer) in zip(entries, answers) {
            let isMatch = answer == UInt8(ENGF_HISTORY_UNKNOWN) ? core.matches(entry.connection, in: context.query) : answer == UInt8(ENGF_HISTORY_YES)
            if isMatch { kept.append(entry) }
        }
        return ConnectionList(entries: kept[...])
    }

    public func keep(only list: ConnectionList, now: ContinuousClock.Instant = .now) {
        if now - lastSearch > Self.idleLifetime, count > 0 { removeAll(); return }
        guard count > list.count + list.count / 4 + 1_024 else { return }
        let keys = list.keys
        keys.withUnsafeBufferPointer { engf_history_retain(history, $0.baseAddress, $0.count) }
    }

    public func removeAll() {
        engf_history_clear(history)
        names.removeAll()
    }

    private func put(_ entry: ConnectionList.Entry) {
        let bytes = SearchCore.facts(of: entry.connection)
        _ = bytes.withUnsafeBufferPointer { engf_history_put(history, entry.key, entry.stamp, $0.baseAddress, $0.count) }
    }

    private func select(_ core: SearchCore, _ entries: ArraySlice<ConnectionList.Entry>, _ context: Context) -> [UInt8] {
        let keys = entries.map(\.key), stamps = entries.map(\.stamp)
        var answers = [UInt8](repeating: UInt8(ENGF_HISTORY_UNKNOWN), count: entries.count)
        let isAnswered = keys.withUnsafeBufferPointer { keys in
            stamps.withUnsafeBufferPointer { stamps in
                answers.withUnsafeMutableBufferPointer { answers in
                    context.bytes.withUnsafeBufferPointer { bytes in
                        engf_history_select(history, core.search, bytes.baseAddress, bytes.count, keys.baseAddress, stamps.baseAddress,
                                            keys.count, answers.baseAddress)
                    }
                }
            }
        }
        return isAnswered ? answers : [UInt8](repeating: UInt8(ENGF_HISTORY_UNKNOWN), count: entries.count)
    }

    private func send(_ resolved: [String: String]) {
        guard resolved != names else { return }
        for (address, name) in resolved where names[address] != name {
            let address = RuleWire.characters(address.lowercased(), composed: true)
            let host = RuleWire.characters(DomainName.normalize(name), composed: true)
            let word = RuleWire.characters(name.lowercased(), composed: true)
            address.withUnsafeBufferPointer { a in
                host.withUnsafeBufferPointer { h in
                    word.withUnsafeBufferPointer { w in
                        engf_history_name(history, a.baseAddress, a.count, h.baseAddress, h.count, w.baseAddress, w.count)
                    }
                }
            }
        }
        names = resolved
    }

    private struct Context {
        let query: ConnectionQuery.Context
        let bytes: [UInt8]
    }

    private static func bytes(of context: ConnectionQuery.Context) -> Context {
        var w = RuleWire(reserving: 64)
        w.byte((context.showLocations ? UInt8(ENGF_HISTORY_SHOWS_LOCATIONS) : 0) | (context.searchesInterface ? UInt8(ENGF_HISTORY_SEARCHES_INTERFACE) : 0))
        for names in [context.ruleNames, context.listNames] {
            w.list(Array(names)) { w, pair in
                w.characters(pair.key.uuidString)
                w.characters(pair.value.lowercased())
            }
        }
        return Context(query: context, bytes: w.bytes)
    }
}
