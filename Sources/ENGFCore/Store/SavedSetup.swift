import ENGFRust
import Foundation

final class SavedSetup {
    enum Part: UInt8, CaseIterable {
        case ruleGroups, rules, appGroups, profiles, blocklists, hostGroups, portGroups, schedules, settings
    }

    enum Source: UInt8 { case missing, saved, copy, unreadable }

    private let setup: OpaquePointer

    init(path: String, now: Date = Date()) throws {
        var code: Int32 = 0, path = path
        guard let setup = path.withUTF8({ engf_setup_read($0.baseAddress, $0.count, now.timeIntervalSince1970, &code) }) else {
            throw SQLiteError(code: code, message: "the setup could not be read", sql: "")
        }
        self.setup = setup
    }

    deinit { engf_setup_free(setup) }

    func items(_ part: Part) -> Data { Data(WireReader.filled(room: 65_536) { engf_setup_items(setup, part.rawValue, $0, $1) }) }

    func refused(_ part: Part) -> Int { engf_setup_refused(setup, part.rawValue) }

    func source(_ part: Part) -> Source { Source(rawValue: engf_setup_source(setup, part.rawValue)) ?? .missing }

    var damagedSettings: [String] {
        String(decoding: WireReader.filled { engf_setup_damaged(setup, $0, $1) }, as: UTF8.self).split(separator: "\n").map(String.init)
    }

    var feedKeys: [UUID: String] {
        var reader = WireReader(WireReader.filled { engf_setup_feed_keys(setup, $0, $1) })
        let keys = reader.list { reader in reader.text().flatMap { id in reader.text().map { (UUID(uuidString: id), $0) } } } ?? []
        return Dictionary(keys.compactMap { id, key in id.map { ($0, key) } }) { first, _ in first }
    }

    var holdsFilter: Bool { engf_setup_holds(setup, false) }
    var holdsEndpoint: Bool { engf_setup_holds(setup, true) }

    func hasEntries(_ entries: BlocklistEntries, list: Int) -> Bool {
        guard let texts = entries.texts else { return engf_setup_has_entries(setup, list, nil) }
        return texts.withHandle { engf_setup_has_entries(setup, list, $0) }
    }

    struct Differences: Equatable {
        var count: Int
        var places: [Int]
    }

    private static let mostPlaces = 1_000

    func differences(_ part: Part, from other: Data) -> Differences? {
        var count: Int64 = 0
        let places = [UInt8](other).withUnsafeBufferPointer { other in
            [UInt32](unsafeUninitializedCapacity: Self.mostPlaces) { out, filled in
                count = engf_setup_differences(setup, part.rawValue, other.baseAddress, other.count, out.baseAddress, Self.mostPlaces, &filled)
            }
        }
        return count < 0 ? nil : Differences(count: Int(count), places: places.map(Int.init))
    }

    func refusedPlaces(_ part: Part) -> [Int] {
        [UInt32](unsafeUninitializedCapacity: Self.mostPlaces) { out, filled in
            filled = min(Self.mostPlaces, engf_setup_refused_places(setup, part.rawValue, out.baseAddress, Self.mostPlaces))
        }.map(Int.init)
    }
}
