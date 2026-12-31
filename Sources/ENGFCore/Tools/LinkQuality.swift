import ENGFRust
import Foundation

public struct LinkSummary: Sendable, Hashable {
    public var count: Int
    public var latencyMilliseconds: Double?
    public var lossPercent: Double
}

public struct LinkWatch: Sendable, Hashable {
    public var ruleID: UUID
    public var primary: String
    public var fallback: RouteFallback

    public init(ruleID: UUID, primary: String, fallback: RouteFallback) {
        self.ruleID = ruleID; self.primary = primary; self.fallback = fallback
    }

    public static func watches(in rules: [Rule]) -> [LinkWatch] {
        rules.compactMap { rule in
            guard rule.isEnabled, rule.action == .allow || rule.scheduledAction == .allow, case .interface(let name)? = rule.routeVia,
                  let fallback = rule.linkFallback else { return nil }
            return LinkWatch(ruleID: rule.id, primary: name, fallback: fallback)
        }
    }
}

public struct LinkStatus: Sendable, Hashable {
    public enum State: Sendable { case primary, fallback }

    public var state: State
    public var since: Date?
    public var primary: LinkSummary
    public var alternative: LinkSummary
}

public struct LinkChange: Sendable, Hashable {
    public var ruleID: UUID
    public var to: LinkStatus.State
    public var status: LinkStatus
}

public final class LinkTracker {
    public enum Probe: Sendable, Equatable {
        case noGateway
        case lost
        case reply(milliseconds: Double)
    }

    public private(set) var watches: [LinkWatch] = []
    private let links = engf_links_new()
    private static let statusBytes = 68

    public init() {}

    deinit { engf_links_free(links) }

    public var interfaces: Set<String> { Set(watches.flatMap { [$0.primary, $0.fallback.interface] }) }

    public func watch(_ new: [LinkWatch]) {
        guard new != watches else { return }
        watches = new
        let block = RuleWire.written { w in
            w.list(new) { w, watch in
                w.id(watch.ruleID)
                w.text(watch.primary)
                w.text(watch.fallback.interface)
                for limit in [watch.fallback.maxLatencyMilliseconds, watch.fallback.maxLossPercent] { w.optional(limit) { $0.real(Double($1)) } }
            }
        }
        _ = block.read { engf_links_watch(links, $0, $1) }
    }

    public func ingest(_ results: [String: Probe], now: Date) -> [LinkChange] {
        let block = RuleWire.written { w in
            w.list(results) { w, result in
                w.text(result.key)
                switch result.value {
                case .noGateway: w.byte(0)
                case .lost: w.byte(1)
                case .reply(let milliseconds): w.byte(2); w.real(milliseconds)
                }
            }
        }
        let changed = block.read { block, count in
            WireReader.filled(room: 4 + watches.count * Self.statusBytes) { engf_links_take(links, block, count, now.timeIntervalSinceReferenceDate, $0, $1) }
        }
        return Self.statuses(changed).map { LinkChange(ruleID: $0.0, to: $0.1.state, status: $0.1) }
    }

    public func statuses(now: Date) -> [UUID: LinkStatus] {
        let all = WireReader.filled(room: 4 + watches.count * Self.statusBytes) { engf_links_statuses(links, now.timeIntervalSinceReferenceDate, $0, $1) }
        return Dictionary(Self.statuses(all), uniquingKeysWith: { first, _ in first })
    }

    private static func statuses(_ bytes: [UInt8]) -> [(UUID, LinkStatus)] {
        func summary(_ r: inout WireReader) -> LinkSummary? {
            guard let count = r.number(UInt32.self), let latency = r.optional({ $0.real() }), let loss = r.real() else { return nil }
            return LinkSummary(count: Int(count), latencyMilliseconds: latency, lossPercent: loss)
        }
        var reader = WireReader(bytes)
        return reader.list { r in
            guard let id = r.id(), let isFallback = r.flag(), let since = r.optional({ $0.real() }), let primary = summary(&r), let alternative = summary(&r)
            else { return nil }
            return (id, LinkStatus(state: isFallback ? .fallback : .primary, since: since.map(Date.init(timeIntervalSinceReferenceDate:)),
                                   primary: primary, alternative: alternative))
        } ?? []
    }
}
