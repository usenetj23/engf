import Foundation
import Testing
@testable import ENGFCore

@Suite("Who may change protection") struct ProtectionGateTests {
    private typealias Gate = ProtectionGate

    private func reference(_ change: Gate.Change, _ origin: Gate.Origin, _ facts: Gate.Facts) -> Gate.Verdict {
        let enforces = facts.contains(.managedEnforces)
        func managed(_ isManagedPart: Bool, by origin: Gate.Origin) -> Bool { origin != .app && isManagedPart }
        func permits(raises: Bool = false) -> Gate.Verdict {
            guard origin != .app, !raises else { return .allowed }
            if origin == .window, !facts.contains(.byHand) { return .notByHand }
            return facts.contains(.locked) ? .locked : .allowed
        }
        return switch change {
        case .other(let raises): permits(raises: raises)
        case .mode: managed(facts.contains(.managesMode), by: origin) ? .managed : permits()
        case .filter(let on): managed(enforces && !on, by: origin) ? .managed : permits(raises: on)
        case .monitorOnly(let on): managed(enforces && on, by: origin) ? .managed : permits(raises: !on)
        case .pause: managed(enforces, by: .user) ? .managed : permits()
        case .lockdown(let on): permits(raises: on)
        }
    }

    @Test func everyCaseIsAsBefore() {
        let changes: [Gate.Change] = [.mode, .pause] + [true, false].flatMap { [.other(raisesProtection: $0), .filter($0), .monitorOnly($0), .lockdown($0)] }
        for change in changes {
            for origin in Gate.Origin.allCases {
                for bits in UInt8(0)..<16 {
                    let facts = Gate.Facts(rawValue: bits)
                    #expect(Gate.judge(change, by: origin, facts) == reference(change, origin, facts), "\(change) \(origin) \(bits)")
                }
            }
        }
    }

    @Test func theWindowIsAsBefore() {
        let now = Date(timeIntervalSinceReferenceDate: 800_000_000.123_456), all = RiskyChange.allCases
        let sets = (0..<32).map { bits in Set(all.enumerated().filter { bits & 1 << $0.offset != 0 }.map(\.element)) }
        for seconds in RevertWindow.choices + [0, 59, 1_000] {
            let full = now.addingTimeInterval(TimeInterval(RevertWindow.bounded(seconds: seconds)))
            for risky in sets {
                for isGuarded in [true, false] {
                    let fresh = RevertWindow.step(open: nil, risky: risky, isGuarded: isGuarded, seconds: seconds, now: now)
                    #expect(fresh == (risky.isEmpty || !isGuarded ? .stay : .open(full)))
                    for waiting in sets where !waiting.isEmpty {
                        let window = RevertWindow(deadline: now.addingTimeInterval(17.000_001), kinds: waiting)
                        let next = RevertWindow.step(open: window, risky: risky, isGuarded: isGuarded, seconds: seconds, now: now)
                        #expect(next == (risky.isEmpty ? .close : .grow(risky.isSubset(of: waiting) ? window.deadline : full)))
                    }
                }
            }
        }
    }
}
