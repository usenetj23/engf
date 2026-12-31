import ENGFRust
import Foundation

public struct KillChainResult: Sendable, Hashable {
    public struct Step: Sendable, Hashable {
        public let at: Date
        public let family: String
        public let kind: SecurityAlertKind
        public let message: String
    }

    public let entityKey: String
    public let families: [String]
    public let steps: [Step]
    public let firedAt: Date
    let window: TimeInterval

    public var entity: String { String(entityKey.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false).last ?? "") }

    public var alert: SecurityAlert {
        SecurityAlert(kind: .killchain, severity: .critical, message: message, entity: entity, appNames: [], occurredAt: firedAt)
    }

    public var message: String {
        let count = String(families.count), minutes = String(Int(window / 60))
        var lines = [stored("Correlated attack chain on \(entity): \(count) independent signal families (\(families.joined(separator: ", "))) inside \(minutes) min (treat as an active incident)")]
        let clock = DateFormatter()
        clock.locale = Locale(identifier: "en_US_POSIX")
        clock.dateFormat = "HH:mm"
        for step in steps {
            let msg = step.message.count > 80 ? String(step.message.prefix(80)) + "…" : step.message
            lines.append(stored("\(clock.string(from: step.at))  \(step.family)/\(step.kind.storedTitle): \(msg)"))
        }
        return lines.joined(separator: "\n")
    }
}

public struct KillChainCorrelator: Sendable {
    private let window: TimeInterval
    private var chain: Chain

    public init(window: TimeInterval = 900, threshold: Int = 3, cooldown: TimeInterval = 3600) {
        self.window = window
        chain = Chain(engf_chain_new(window, max(0, threshold), cooldown))
    }

    var trackedEntities: Int { engf_chain_counts(chain.handle).subjects }
    var chainsFired: Int { engf_chain_counts(chain.handle).fired }

    private mutating func own() -> OpaquePointer {
        if !isKnownUniquelyReferenced(&chain), let copy = engf_chain_copy(chain.handle) { chain = Chain(copy) }
        return chain.handle
    }

    public mutating func observe(_ alert: SecurityAlert, now: Date) -> SecurityAlert? { observeChain(alert, now: now)?.alert }

    mutating func observeChain(_ alert: SecurityAlert, now: Date) -> KillChainResult? {
        let wire = RuleWire.written { $0.raised(alert); $0.text(String(alert.message.prefix(120))) }
        let handle = own()
        guard var block = wire.read({ engf_chain_observe(handle, $0, $1, now.timeIntervalSinceReferenceDate).map { PcapBlock($0) } }) else { return nil }
        return KillChainResult(entityKey: block.text(), families: block.list { $0.text() }, steps: block.list { block in
            .init(at: block.time(), family: block.text(), kind: SecurityAlertKind(wireCode: block.number()) ?? .custom, message: block.text())
        }, firedAt: now, window: window)
    }

    private final class Chain: @unchecked Sendable {
        let handle: OpaquePointer

        init(_ handle: OpaquePointer) { self.handle = handle }
        deinit { engf_chain_free(handle) }
    }
}
