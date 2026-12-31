import ENGFRust
import Foundation

public enum RestoreDifference {
    public enum Kind: UInt8, CaseIterable, Sendable {
        case rule, group, section, appGroup, hostGroup, portGroup, schedule, profile, blocklist, settings
    }

    public static func fields(_ kind: Kind, _ old: Data, _ new: Data) -> [String]? {
        let answer = old.withUnsafeBytes { old in
            new.withUnsafeBytes { new in
                engf_restore_fields(kind.rawValue, old.bindMemory(to: UInt8.self).baseAddress, old.count, new.bindMemory(to: UInt8.self).baseAddress, new.count)
            }
        }
        guard var block = answer.map({ PcapBlock($0) }) else { return nil }
        return block.list { $0.text() }
    }

    public static func harmless(_ kind: Kind) -> Set<String> {
        let lines = WireReader.filled(room: 256) { engf_restore_harmless(kind.rawValue, $0, $1) }
        return Set(String(decoding: lines, as: UTF8.self).split(separator: "\n").map(String.init))
    }

    public struct Rules: Equatable, Sendable {
        public var shown: [Int], lost: [Int]
        public var blocking: Int, gone: Int
    }

    public enum RulesAnswer: Equatable, Sendable {
        case rules(Rules)
        case anotherOrder
    }

    public static func rules(_ question: Data) -> RulesAnswer? {
        let answer = question.withUnsafeBytes { engf_restore_rules($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard var block = answer.map({ PcapBlock($0) }) else { return nil }
        let rules = block.optional { block in
            Rules(shown: block.list { $0.count() }, lost: block.list { $0.count() }, blocking: block.count(), gone: block.count())
        }
        return rules.map(RulesAnswer.rules) ?? .anotherOrder
    }
}
