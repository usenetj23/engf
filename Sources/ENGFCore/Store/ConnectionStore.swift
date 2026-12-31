import ENGFRust
import Foundation
import Synchronization

public final class ConnectionStore {
    private let order = engf_order_new()
    private var places: [ConnectionList.Entry?] = []
    private var apps: [String: AppIdentity] = [:]
    private var reasons: Set<String> = []
    static let maximumShared = 20_000

    public init() {}
    deinit { engf_order_free(order) }

    public private(set) var count = 0
    public var isEmpty: Bool { count == 0 }

    public var values: some Collection<Connection> { places.lazy.compactMap { $0?.connection } }

    public subscript(id: String) -> Connection? {
        get {
            let place = Self.bytes(of: id) { engf_order_find(order, $0.baseAddress, $0.count) }
            return place == .max ? nil : places[Int(place)]?.connection
        }
        set {
            if let newValue { put(newValue, id: id) } else { remove(id) }
        }
    }

    private func put(_ connection: Connection, id: String) {
        let time = connection.lastSeen.timeIntervalSinceReferenceDate
        let found = Self.bytes(of: id) { engf_order_put(order, $0.baseAddress, $0.count, time) }
        guard found != .max else { return }
        let place = Int(found)
        while places.count <= place { places.append(nil) }
        if places[place] == nil { count += 1 }
        places[place] = ConnectionList.Entry(shared(connection))
    }

    func shared(_ connection: Connection) -> Connection {
        var connection = connection
        if apps.count >= Self.maximumShared { apps.removeAll(keepingCapacity: true) }
        if reasons.count >= Self.maximumShared { reasons.removeAll(keepingCapacity: true) }
        if let known = apps[connection.app.id], known == connection.app {
            connection.app = known
        } else {
            apps[connection.app.id] = connection.app
        }
        connection.verdict.reason = reasons.insert(connection.verdict.reason).memberAfterInsert
        return connection
    }

    private func remove(_ id: String) {
        let place = Self.bytes(of: id) { engf_order_remove(order, $0.baseAddress, $0.count) }
        guard place != .max else { return }
        places[Int(place)] = nil
        count -= 1
    }

    public func removeAll() {
        for id in values.map(\.id) { remove(id) }
        places.removeAll()
        apps.removeAll()
        reasons.removeAll()
    }

    public var changed: [Connection] { entries(changed: true).map(\.connection) }

    public func refreshedList() -> ConnectionList? {
        guard engf_order_refresh(order) else { return nil }
        return ConnectionList(entries: entries(changed: false)[...])
    }

    private func entries(changed: Bool) -> [ConnectionList.Entry] {
        var count = 0
        let first = engf_order_places(order, changed, &count)
        return UnsafeBufferPointer(start: first, count: count).compactMap { places[Int($0)] }
    }

    private static func bytes<R>(of id: String, _ body: (UnsafeBufferPointer<UInt8>) -> R) -> R {
        var id = id
        return id.withUTF8(body)
    }
}

public enum ConnectionKey {
    public static func of(_ id: String) -> UInt64 {
        var hasher = Hasher()
        hasher.combine(id)
        return UInt64(bitPattern: Int64(hasher.finalize()))
    }
}

public struct SharedConnection: Sendable {
    @usableFromInline let entry: ConnectionList.Entry
    @inlinable init(_ entry: ConnectionList.Entry) { self.entry = entry }
    public init(_ connection: Connection) { entry = ConnectionList.Entry(connection) }

    @inlinable public var connection: Connection { entry.connection }
    @inlinable public var key: UInt64 { entry.key }
    @inlinable public var storedKey: UInt64 { entry.storedKey }
    public func isSame(as other: SharedConnection) -> Bool { entry === other.entry || entry.connection == other.entry.connection }
}

public struct ConnectionList: RandomAccessCollection, Sendable {
    @usableFromInline final class Entry: Sendable {
        @usableFromInline let connection: Connection
        @usableFromInline let key: UInt64
        @usableFromInline let storedKey: UInt64
        let stamp: UInt64
        @usableFromInline init(_ connection: Connection) {
            self.connection = connection
            key = ConnectionKey.of(connection.id)
            storedKey = FlowTraffic.key(connection.id)
            stamp = Self.stamps.add(1, ordering: .relaxed).newValue
        }

        private static let stamps = Atomic<UInt64>(0)
    }

    @usableFromInline let entries: ArraySlice<Entry>

    @inlinable init(entries: ArraySlice<Entry>) { self.entries = entries }

    public init(_ connections: some Sequence<Connection> = []) { self.init(entries: connections.map(Entry.init)[...]) }

    @inlinable public var startIndex: Int { entries.startIndex }
    @inlinable public var endIndex: Int { entries.endIndex }
    @inlinable public subscript(position: Int) -> Connection { entries[position].connection }
    @inlinable public subscript(bounds: Range<Int>) -> ConnectionList { ConnectionList(entries: entries[bounds]) }

    @inlinable public func shared(at position: Int) -> SharedConnection { SharedConnection(entries[position]) }

    public var keys: [UInt64] { entries.map(\.key) }
    public var storedKeys: [UInt64] { entries.map(\.storedKey) }

    public func appending(_ others: [SharedConnection]) -> ConnectionList {
        others.isEmpty ? self : ConnectionList(entries: entries + others.map(\.entry))
    }

    @inlinable public func narrowed(_ isIncluded: (Connection) throws -> Bool) rethrows -> ConnectionList {
        ConnectionList(entries: try entries.filter { try isIncluded($0.connection) }[...])
    }
}

extension ConnectionList {
    @inlinable public func map<T>(_ transform: (Connection) throws -> T) rethrows -> [T] { try entries.map { try transform($0.connection) } }
    @inlinable public func compactMap<T>(_ transform: (Connection) throws -> T?) rethrows -> [T] { try entries.compactMap { try transform($0.connection) } }
    @inlinable public func filter(_ isIncluded: (Connection) throws -> Bool) rethrows -> [Connection] { try narrowed(isIncluded).entries.map(\.connection) }
    @inlinable public func count(where isIncluded: (Connection) throws -> Bool) rethrows -> Int {
        try entries.reduce(0) { try isIncluded($1.connection) ? $0 + 1 : $0 }
    }
    @inlinable public func first(where isIncluded: (Connection) throws -> Bool) rethrows -> Connection? {
        try entries.first { try isIncluded($0.connection) }?.connection
    }
    @inlinable public func contains(where isIncluded: (Connection) throws -> Bool) rethrows -> Bool {
        try entries.contains { try isIncluded($0.connection) }
    }
}

extension ConnectionList: Equatable {
    public static func == (a: ConnectionList, b: ConnectionList) -> Bool {
        a.count == b.count && zip(a.entries, b.entries).allSatisfy { $0 === $1 || $0.connection == $1.connection }
    }
}

extension ConnectionList: ExpressibleByArrayLiteral {
    public init(arrayLiteral elements: Connection...) { self.init(elements) }
}
