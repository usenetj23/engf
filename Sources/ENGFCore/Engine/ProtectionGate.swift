import ENGFRust
import Foundation

public enum ProtectionGate {
    public enum Change: Sendable, Equatable {
        case other(raisesProtection: Bool)
        case mode, filter(Bool), monitorOnly(Bool), pause, lockdown(Bool)

        fileprivate var plain: (UInt8, Bool) {
            switch self {
            case .other(let raises): (0, raises)
            case .mode: (1, false)
            case .filter(let on): (2, on)
            case .monitorOnly(let on): (3, on)
            case .pause: (4, true)
            case .lockdown(let on): (5, on)
            }
        }
    }

    public enum Origin: UInt8, Sendable, CaseIterable { case app, user, window }

    public struct Facts: OptionSet, Sendable {
        public let rawValue: UInt8
        public init(rawValue: UInt8) { self.rawValue = rawValue }
        public static let locked = Facts(rawValue: 1), byHand = Facts(rawValue: 2), managedEnforces = Facts(rawValue: 4), managesMode = Facts(rawValue: 8)
    }

    public enum Verdict: UInt8, Sendable { case allowed, managed, notByHand, locked }

    public static func judge(_ change: Change, by origin: Origin, _ facts: Facts) -> Verdict {
        let (number, isOn) = change.plain
        return Verdict(rawValue: engf_protection_judge(number, isOn, origin.rawValue, facts.rawValue)) ?? .locked
    }
}

extension RevertWindow {
    public enum Step: Equatable, Sendable { case stay, close, open(Date), grow(Date) }

    public static func step(open window: RevertWindow?, risky: Set<RiskyChange>, isGuarded: Bool, seconds: Int, now: Date) -> Step {
        func bits(_ kinds: Set<RiskyChange>) -> UInt8 {
            RiskyChange.allCases.enumerated().reduce(0) { kinds.contains($1.element) ? $0 | 1 << UInt8($1.offset) : $0 }
        }
        let step = engf_revert_step(window.map { bits($0.kinds) } ?? 0, window?.deadline.timeIntervalSinceReferenceDate ?? 0, bits(risky), isGuarded, Double(seconds),
                                    now.timeIntervalSinceReferenceDate)
        let deadline = Date(timeIntervalSinceReferenceDate: step.deadline)
        return switch step.kind {
        case 1: .close
        case 2: .open(deadline)
        case 3: .grow(deadline)
        default: .stay
        }
    }

    public func isOver(at now: Date) -> Bool { engf_revert_is_over(deadline.timeIntervalSinceReferenceDate, now.timeIntervalSinceReferenceDate) }
}
