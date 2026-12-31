import ENGFRust
import Foundation

public enum RestoreFinding {
    public static func found(_ question: Data) -> [String]? {
        let answer = question.withUnsafeBytes { engf_restore_review($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
        guard var block = answer.map({ PcapBlock($0) }) else { return nil }
        let found = block.list { block -> String? in
            let kind = block.number(UInt8.self), count = block.count(), name = block.optional { $0.text() }
            return sentence(kind, count, name, block.list { change($0.number(), $0.count(), $0.text(), $0.text()) })
        }
        return found.contains(nil) ? nil : found.compactMap { $0 }
    }

    public static func deniesLeftOut(_ count: Int) -> String { tr("without some of its Deny rules for programs, for lack of room (\(count))") }

    private static func sentence(_ kind: UInt8, _ count: Int, _ given: String?, _ changes: [String]) -> String? {
        let name = BuiltInNames.profile(given ?? ""), listed = changes.joined(separator: tr(" and "))
        return switch kind {
        case 0: tr("switching to the looser profile \(name)")
        case 1: tr("the looser profile \(name)")
        case 2: tr("the profile \(name) with \(listed)")
        case 3: tr("the looser profile \(name) switching on by itself")
        case 4: tr("switching to the profile \(name) with \(listed)")
        case 5: tr("the stricter profile \(name) not switching on as it does now")
        case 6: deniesLeftOut(count)
        case 7: tr("rules by precedence instead of top to bottom")
        case 8: tr("rules top to bottom instead of by precedence")
        case 9: tr("rule sections switched off (\(count))")
        case 10: tr("rule groups switched off (\(count))")
        case 11: tr("fewer custom alert rules (\(count))")
        case 12: tr("weaker answers to findings")
        case 13: given.map { tr("the hosts file of the profile \($0)") } ?? tr("no hosts profile")
        default: nil
        }
    }

    private static func change(_ kind: UInt8, _ count: Int, _ theirs: String, _ mine: String) -> String {
        func title(_ mode: String) -> String { OperatingMode(rawValue: mode)?.longTitle ?? mode }
        return switch kind {
        case 0: tr("\(title(theirs)) instead of \(title(mine))")
        case 1: tr("incoming connections allowed")
        case 2: tr("incoming connections from the local network")
        case 3: tr("other domain resolvers")
        case 4: tr("fewer blocklists (\(count))")
        default: tr("other rule groups")
        }
    }
}
