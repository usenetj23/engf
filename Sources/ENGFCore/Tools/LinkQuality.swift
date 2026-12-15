import Foundation

public struct LinkSummary: Sendable, Hashable {
    public var count: Int
    public var latencyMilliseconds: Double?
    public var lossPercent: Double

    public static let empty = LinkSummary(count: 0, latencyMilliseconds: nil, lossPercent: 0)

    public static let minimumSamples = 3

    public var isMeasured: Bool { count >= Self.minimumSamples }

    public func isPoor(by limits: RouteFallback) -> Bool {
        guard isMeasured else { return false }
        guard let latency = latencyMilliseconds else { return true }
        if let max = limits.maxLatencyMilliseconds, latency > Double(max) { return true }
        if let max = limits.maxLossPercent, lossPercent > Double(max) { return true }
        return false
    }
}

public struct LinkWindow: Sendable, Equatable {
    public static let length: TimeInterval = 30

    private var samples: [(at: Date, milliseconds: Double?)] = []

    public init() {}

    public static func == (a: LinkWindow, b: LinkWindow) -> Bool {
        a.samples.count == b.samples.count && zip(a.samples, b.samples).allSatisfy { $0.at == $1.at && $0.milliseconds == $1.milliseconds }
    }

    public mutating func add(_ milliseconds: Double?, at: Date) {
        samples.append((at, milliseconds))
        prune(now: at)
    }

    public mutating func clear() { samples.removeAll() }

    private mutating func prune(now: Date) {
        samples.removeAll { now.timeIntervalSince($0.at) > Self.length }
    }

    public func summary(now: Date) -> LinkSummary {
        let recent = samples.filter { now.timeIntervalSince($0.at) <= Self.length }
        guard !recent.isEmpty else { return .empty }
        let answered = recent.compactMap(\.milliseconds)
        let mean = answered.isEmpty ? nil : answered.reduce(0, +) / Double(answered.count)
        return LinkSummary(count: recent.count, latencyMilliseconds: mean,
                           lossPercent: Double(recent.count - answered.count) / Double(recent.count) * 100)
    }
}

public struct LinkSwitch: Sendable, Equatable {
    public enum State: String, Sendable, Equatable { case primary, fallback }

    public static let recoverSeconds: TimeInterval = 60

    public private(set) var state = State.primary
    public private(set) var since: Date?
    private var goodSince: Date?

    public init() {}

    public mutating func evaluate(primary: LinkSummary, alternative: LinkSummary, limits: RouteFallback, now: Date) -> State? {
        switch state {
        case .primary:
            guard primary.isPoor(by: limits), alternative.isMeasured, !alternative.isPoor(by: limits) else { return nil }
            state = .fallback; since = now; goodSince = nil
            return .fallback
        case .fallback:
            guard primary.isMeasured, !primary.isPoor(by: limits) else { goodSince = nil; return nil }
            let start = goodSince ?? now
            goodSince = start
            guard now.timeIntervalSince(start) >= Self.recoverSeconds else { return nil }
            state = .primary; since = now; goodSince = nil
            return .primary
        }
    }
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
    public var state: LinkSwitch.State
    public var since: Date?
    public var primary: LinkSummary
    public var alternative: LinkSummary
}

public struct LinkChange: Sendable, Hashable {
    public var ruleID: UUID
    public var to: LinkSwitch.State
    public var status: LinkStatus
}

public struct LinkTracker: Sendable {
    public enum Probe: Sendable, Equatable {
        case noGateway
        case lost
        case reply(milliseconds: Double)
    }

    public private(set) var watches: [LinkWatch] = []
    private var windows: [String: LinkWindow] = [:]
    private var switches: [UUID: LinkSwitch] = [:]

    public init() {}

    public var interfaces: Set<String> { Set(watches.flatMap { [$0.primary, $0.fallback.interface] }) }

    public var fallbackRules: Set<UUID> { Set(switches.filter { $0.value.state == .fallback }.keys) }

    public mutating func watch(_ new: [LinkWatch]) {
        guard new != watches else { return }
        let old = Dictionary(watches.map { ($0.ruleID, $0) }, uniquingKeysWith: { first, _ in first })
        switches = switches.filter { id, _ in new.contains { $0.ruleID == id && old[id] == $0 } }
        watches = new
        windows = windows.filter { interfaces.contains($0.key) }
    }

    public mutating func ingest(_ results: [String: Probe], now: Date) -> [LinkChange] {
        for (name, probe) in results where interfaces.contains(name) {
            switch probe {
            case .noGateway: windows[name]?.clear()
            case .lost: windows[name, default: LinkWindow()].add(nil, at: now)
            case .reply(let ms): windows[name, default: LinkWindow()].add(ms, at: now)
            }
        }
        var changes: [LinkChange] = []
        for watch in watches {
            var current = switches[watch.ruleID] ?? LinkSwitch()
            let status = LinkStatus(state: current.state, since: current.since,
                                    primary: summary(watch.primary, now: now), alternative: summary(watch.fallback.interface, now: now))
            if let to = current.evaluate(primary: status.primary, alternative: status.alternative, limits: watch.fallback, now: now) {
                changes.append(LinkChange(ruleID: watch.ruleID, to: to, status: self.status(of: current, watch, now: now)))
            }
            switches[watch.ruleID] = current
        }
        return changes
    }

    public func status(for ruleID: UUID, now: Date) -> LinkStatus? {
        guard let watch = watches.first(where: { $0.ruleID == ruleID }) else { return nil }
        return status(of: switches[ruleID] ?? LinkSwitch(), watch, now: now)
    }

    private func status(of current: LinkSwitch, _ watch: LinkWatch, now: Date) -> LinkStatus {
        LinkStatus(state: current.state, since: current.since, primary: summary(watch.primary, now: now),
                   alternative: summary(watch.fallback.interface, now: now))
    }

    private func summary(_ interface: String, now: Date) -> LinkSummary { windows[interface]?.summary(now: now) ?? .empty }
}
