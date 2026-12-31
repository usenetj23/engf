import ENGFRust
import Foundation
import Testing
@testable import ENGFCore

typealias FilterForm = FilterReading

extension FilterReading {
    func problems() throws -> [Problem] {
        var reader = WireReader(WireReader.filled { engf_filter_expressions(update, $0, $1) })
        let count = try #require(reader.list { $0.text() }).count
        #expect(engf_filter_check(update, [UInt8](repeating: 1, count: count + 1), count + 1) == Checked.notChecked.rawValue)
        let checked = check(), found = try #require(foundProblems)
        #expect((checked == .heldBack) == found.contains(where: \.holdsBack))
        return found
    }

    func entries(_ place: Int) -> [BlocklistEntry] {
        guard let names = engf_filter_entries(update, place) else { return [] }
        defer { engf_names_free(names) }
        return (0..<engf_names_count(names)).map { index in
            var kind: UInt8 = 0
            let text = WireReader.filled(room: 64) { Int(engf_names_get(names, index, &kind, $0, $1)) }
            return BlocklistEntry(stored: String(decoding: text, as: UTF8.self), kind: BlocklistEntryKind(code: kind)!)
        }
    }
}

extension FilterReading.Contents {
    func changes() throws -> (new: [UUID: Double], gone: Set<UUID>, missing: Set<UUID>) {
        let found = try #require(changes)
        return (found.unwritten, found.gone, found.missing)
    }
}
