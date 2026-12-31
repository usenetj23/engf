import ENGFRust
import Foundation

public struct InForce: Sendable {
    public enum Source: UInt8, Sendable, CaseIterable {
        case again
        case saved, app
        case reverted
        case managed
    }

    public struct Way: Sendable, Equatable {
        public var isStrict: Bool
        public var trustsVPN: Bool
        public var trustsExit: Bool
        public var validates: Bool
        public var saves: Bool
    }

    private var state = EngfInForce()

    public init() {}

    public var hasApp: Bool { state.has_app }
    public var keyAnswers: Int { Int(state.key_answers) }

    public func way(for source: Source, exitReadAt: Date?) -> Way {
        let way = withUnsafePointer(to: state) { engf_in_force_begin($0, source.rawValue, exitReadAt != nil, exitReadAt?.timeIntervalSinceReferenceDate ?? 0) }
        return Way(isStrict: way.is_strict, trustsVPN: way.trusts_vpn, trustsExit: way.trusts_exit, validates: way.validates, saves: way.saves)
    }

    public mutating func built(_ source: Source) -> Bool { engf_in_force_built(&state, source.rawValue) }

    public mutating func strict() { _ = engf_in_force_note(&state, 0, 0) }

    public func refused(_ fault: ConfigurationFault) -> (needsStrict: Bool, fault: ConfigurationFault) {
        let answer = withUnsafePointer(to: state) { engf_in_force_refused($0, fault.kind == .onlyEssentials) }
        var told = fault
        told.kind = switch answer & 3 {
        case 0: .rejected
        case 1: .rejectedFirst
        default: .onlyEssentials
        }
        return (answer & 4 != 0, told)
    }

    public mutating func networkChanged(at now: Date) { _ = note(1, now) }


    public static let vpnDelay: TimeInterval = engf_in_force_vpn_delay()

    public mutating func observeVPN(_ carries: Bool, at now: Date) -> Bool { note(carries ? 3 : 2, now) }

    public mutating func settleVPN(at now: Date) -> Bool { note(4, now) }

    private mutating func note(_ event: UInt8, _ now: Date) -> Bool { engf_in_force_note(&state, event, now.timeIntervalSinceReferenceDate) }


    public mutating func starts() { _ = engf_in_force_note(&state, 5, 0) }

    public mutating func retry(after last: SavedConfiguration) -> Int? {
        let start: UInt8 = switch last {
        case .none: 0
        case .ready: 1
        case .keyUnavailable: 3
        case .keyGone: 4
        case .damaged: 5
        }
        let seconds = engf_in_force_retry(&state, start)
        return seconds > 0 ? Int(seconds) : nil
    }
}
