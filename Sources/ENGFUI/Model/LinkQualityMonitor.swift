import Foundation
import ENGFCore
import SystemConfiguration

@MainActor @Observable
final class LinkQualityMonitor {
    static let interval: Duration = .seconds(5)

    private(set) var statuses: [UUID: LinkStatus] = [:]
    private(set) var fallbackRules: Set<UUID> = []

    @ObservationIgnored var onChange: (([LinkChange]) -> Void)?
    @ObservationIgnored var probe: @Sendable (String) async -> LinkTracker.Probe = { LinkQualityMonitor.pingGateway(of: $0) }
    @ObservationIgnored var runsOnItsOwn = true
    @ObservationIgnored private var tracker = LinkTracker()
    @ObservationIgnored private var task: Task<Void, Never>?

    @discardableResult
    func watch(_ watches: [LinkWatch], now: Date = Date()) -> Bool {
        let before = tracker.fallbackRules
        tracker.watch(watches)
        publish(now: now)
        if watches.isEmpty { task?.cancel(); task = nil } else if task == nil, runsOnItsOwn { start() }
        return before != tracker.fallbackRules
    }

    func round(now: Date = Date()) async {
        let interfaces = tracker.interfaces
        guard !interfaces.isEmpty else { return }
        let probe = self.probe
        let results = await withTaskGroup(of: (String, LinkTracker.Probe).self) { group in
            for name in interfaces { group.addTask { (name, await probe(name)) } }
            var found: [String: LinkTracker.Probe] = [:]
            for await (name, result) in group { found[name] = result }
            return found
        }
        let changes = tracker.ingest(results, now: now)
        publish(now: now)
        if !changes.isEmpty { onChange?(changes) }
    }

    private func start() {
        task = Task { [weak self] in
            while !Task.isCancelled {
                await self?.round()
                try? await Task.sleep(for: Self.interval)
            }
        }
    }

    private func publish(now: Date) {
        statuses = Dictionary(tracker.watches.compactMap { w in tracker.status(for: w.ruleID, now: now).map { (w.ruleID, $0) } },
                              uniquingKeysWith: { first, _ in first })
        fallbackRules = tracker.fallbackRules
    }


    nonisolated static func gateway(of interface: String) -> String? {
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv4" as CFString) as? [String] else { return nil }
        for key in keys {
            guard let service = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let router = NetworkSignatures.router(fromService: service), router.interface == interface,
                  PingTarget.isIPv4(router.address) else { continue }
            return router.address
        }
        return nil
    }

    nonisolated static func pingGateway(of interface: String) -> LinkTracker.Probe {
        guard let address = gateway(of: interface) else { return .noGateway }
        guard let session = try? PingSession(target: PingTarget(role: .gateway, address: address), interface: interface) else { return .lost }
        guard let ms = session.ping(sequence: UInt16.random(in: .min ... .max)).milliseconds else { return .lost }
        return .reply(milliseconds: ms)
    }
}
