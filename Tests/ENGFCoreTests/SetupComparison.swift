import Foundation
@testable import ENGFCore

struct SetupComparison: Equatable {
    typealias Part = SavedSetup.Part

    private(set) var differences: [Part: Int] = [:]
    private(set) var listsWithOtherEntries = 0
    private(set) var otherFeedKeys = 0
    private(set) var refused: [Part: Int] = [:]
    private(set) var places: [String] = []

    var isSame: Bool { differences.isEmpty && listsWithOtherEntries == 0 && otherFeedKeys == 0 }

    var kinds: [String] {
        Part.allCases.filter { differences[$0] != nil }.map { "\($0)" } + (listsWithOtherEntries > 0 ? ["entries"] : []) + (otherFeedKeys > 0 ? ["feed keys"] : []) + Part.allCases.filter { refused[$0] != nil }.map { "\($0) not read" }
    }

    var summary: String {
        func list(_ counts: [Part: Int]) -> String {
            Part.allCases.compactMap { part in counts[part].map { "\(part) \($0)" } }.joined(separator: ", ")
        }
        let different = [list(differences), listsWithOtherEntries > 0 ? "entries \(listsWithOtherEntries)" : "", otherFeedKeys > 0 ? "feed keys \(otherFeedKeys)" : ""].filter { !$0.isEmpty }.joined(separator: ", ")
        return (isSame ? "same" : "different: \(different)") + (refused.isEmpty ? "" : "; not read: \(list(refused))")
    }

    static func read(path: String, isCopy: Bool = false, now: Date = Date(), between: () throws -> Void = {}) throws -> SetupComparison? {
        let db = try StoreDatabase(path: path, isReadOnly: true)
        try db.run(.sortInMemory)
        func version() throws -> Int64? { try db.query(.changesByOthers, []) { $0.int(0) }.first }
        guard try isCopy || db.query(.journal, [], { $0.text(0) }).first == "wal" else { return nil }
        let before = try version()
        let swift = try SwiftSetup(db)
        try between()
        let library = try SavedSetup(path: path, now: now)
        guard try version() == before else { return nil }
        return SetupComparison(swift, library)
    }

    init(_ swift: SwiftSetup, _ library: SavedSetup) {
        let feedKeys = library.feedKeys
        otherFeedKeys = Set(swift.feedKeys.keys).union(feedKeys.keys).count { swift.feedKeys[$0] != feedKeys[$0] }
        for part in Part.allCases {
            let count = library.refused(part)
            if count > 0 { refused[part] = count }
            if library.source(part) == .unreadable { refused[part] = 1 }
            note("not read", part, library.refusedPlaces(part))
            let isWholeForSwift = !swift.unreadable.contains(part)
            let isWhole = part.isTable || refused[part] == nil
            if isWhole != isWholeForSwift { differences[part] = 1 }
            guard isWhole, isWholeForSwift else { continue }
            let found = swift.parts[part].flatMap { library.differences(part, from: $0) } ?? .init(count: 1, places: [])
            if found.count > 0 { differences[part] = found.count }
            note("different", part, found.places)
        }
        let refusedRows = Part.allCases.filter(\.isTable).reduce(0) { $0 + library.refused($1) }
        if refusedRows != swift.skippedRows { differences[.rules, default: 0] += abs(refusedRows - swift.skippedRows) }
        let lists = swift.entries.enumerated().filter { !library.hasEntries($1, list: $0) }.map(\.offset)
        listsWithOtherEntries = lists.count
        note("other entries", .blocklists, lists)
    }

    private mutating func note(_ what: String, _ part: Part, _ found: [Int]) {
        if !found.isEmpty { places.append("\(part) \(what) at \(found.map(String.init).joined(separator: ", "))") }
    }
}

private extension SavedSetup.Part {
    var isTable: Bool { rawValue <= Self.blocklists.rawValue }
}

struct SwiftSetup {
    var parts: [SavedSetup.Part: Data] = [:]
    var entries: [BlocklistEntries] = []
    var skippedRows = 0
    var feedKeys: [UUID: String] = [:]
    var unreadable: Set<SavedSetup.Part> = []

    init(_ db: StoreDatabase) throws {
        let encoder = JSONEncoder(), decoder = JSONDecoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        decoder.dateDecodingStrategy = .secondsSince1970
        let snapshot = try Store.configuration(from: db, decoder) { _, _ in }
        skippedRows = snapshot.skippedRows
        entries = snapshot.blocklists.map(\.entries)
        for list in snapshot.blocklists { if let key = list.feedAuth?.apiKey, !key.isEmpty { feedKeys[list.id] = key } }
        parts[.ruleGroups] = try encoder.encode(snapshot.groups)
        parts[.rules] = try encoder.encode(snapshot.rules)
        parts[.appGroups] = try encoder.encode(snapshot.appGroups)
        parts[.profiles] = try encoder.encode(snapshot.profiles)
        parts[.blocklists] = try encoder.encode(snapshot.blocklists.map { list in
            var list = list
            list.entries = []
            return list
        })
        try readValue(.settings, StoreKey.appSettings, AppSettings(), from: db, decoder, encoder)
        try readValue(.hostGroups, StoreKey.hostGroups, [HostGroup](), from: db, JSONDecoder(), JSONEncoder())
        try readValue(.portGroups, StoreKey.portGroups, [PortGroup](), from: db, JSONDecoder(), JSONEncoder())
        try readValue(.schedules, StoreKey.schedules, [Schedule](), from: db, JSONDecoder(), JSONEncoder())
    }

    private mutating func readValue<Value: Codable>(
        _ part: SavedSetup.Part, _ key: String, _ standard: Value, from db: StoreDatabase, _ decoder: JSONDecoder, _ encoder: JSONEncoder
    ) throws {
        func text(_ key: String) throws -> Data? { try db.query(.setting, [.text(key)]) { Data($0.text(0).utf8) }.first }
        func decoded(_ data: Data) -> Value? { try? decoder.decode(Value.self, from: data) }
        let saved = try text(key)
        let value = try text(Store.unreadableKey(key)).flatMap(decoded) ?? saved.flatMap(decoded)
        if value == nil, saved != nil { unreadable.insert(part) }
        parts[part] = try encoder.encode(value ?? standard)
    }
}
