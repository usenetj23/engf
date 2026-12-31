import ENGFRust
import Foundation

struct RuleGroupReach {
    enum Verdict: UInt8 {
        case fine, tooBroad
        case tooMuchTogether
    }

    let conditions: [Verdict]
    let entries: [Verdict]

    init(_ entries: BlocklistEntries) { self.init([], entries) }

    init(_ conditions: [RuleCondition], isValid: (Int) -> Bool = { _ in true }, _ entries: BlocklistEntries) {
        var numbers: [AppMatcher: UInt32] = [:]
        let question = RuleWire.written { wire in
            wire.list(Array(conditions.enumerated())) { wire, item in
                let number = numbers[item.element.app] ?? UInt32(clamping: numbers.count)
                numbers[item.element.app] = number
                wire.number(number)
                Self.write(item.element, to: &wire)
                wire.flag(isValid(item.offset))
            }
            wire.list(Self.foreignServers(of: entries)) { $0.number($1.place); $0.exactText($1.server) }
        }
        let answer = { (names: OpaquePointer?) in
            WireReader.filled(room: conditions.count + entries.count) { engf_reach(question.bytes, question.bytes.count, names, $0, $1) }
        }
        let verdicts = entries.texts.map { $0.withHandle { answer($0) } } ?? answer(nil)
        guard verdicts.count == conditions.count + entries.count else {
            self.conditions = conditions.map { _ in .tooBroad }
            self.entries = entries.map { _ in .tooBroad }
            return
        }
        let read = verdicts.map { Verdict(rawValue: $0) ?? .tooBroad }
        self.conditions = Array(read.prefix(conditions.count))
        self.entries = Array(read.dropFirst(conditions.count))
    }

    private static func write(_ condition: RuleCondition, to wire: inout RuleWire) {
        switch condition.app {
        case .any: wire.byte(0)
        case .app(let ref):
            wire.byte(1)
            wire.optionalExactText(ref.path)
            wire.optionalExactText(ref.bundleID)
            wire.flag(ref.path.map(SealedSystemPath.contains) ?? false)
        default: wire.byte(2)
        }
        switch condition.server {
        case .any, .network: wire.byte(0)
        case .domain(let name): wire.byte(1); wire.exactText(name)
        case .host(let name): wire.byte(2); wire.exactText(name)
        case .cidr(let range): wire.byte(3); wire.range(range)
        default: wire.byte(4)
        }
    }

    private static func foreignServers(of entries: BlocklistEntries) -> [(place: UInt32, server: String)] {
        entries.positions(of: .url).compactMap { place in
            let url = entries[Int(place)].value
            guard !url.utf8.allSatisfy({ $0 < 0x80 }) else { return nil }
            return URL(string: url)?.host().map { (place, $0) }
        }
    }
}
