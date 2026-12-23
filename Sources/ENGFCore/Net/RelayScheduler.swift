import ENGFRust
import Foundation
import os

public final class RelayScheduler: @unchecked Sendable {
    public typealias Work = @Sendable (_ done: @escaping @Sendable () -> Void) -> Void

    private struct Waiting {
        let queue: DispatchQueue
        let work: Work
    }

    private struct State {
        let order: OpaquePointer
        var waiting: [UInt64: Waiting] = [:]
        var nextTicket: UInt64 = 1
        var nextFlow: UInt64 = 1
        var wakeAt: UInt64 = 0
    }

    public static let capacity = 32
    public static let lease = Duration.milliseconds(20)
    public static let age = Duration.milliseconds(100)
    public static let maxQueued = 65_536
    public static let uncapped: UInt8 = 3

    private let state: OSAllocatedUnfairLock<State>
    private let timer: DispatchSourceTimer

    public init(capacity: Int = RelayScheduler.capacity, lease: Duration = RelayScheduler.lease, age: Duration = RelayScheduler.age,
                maxQueued: Int = RelayScheduler.maxQueued) {
        let order = engf_relay_order_new(max(1, capacity), Self.nanoseconds(lease), Self.nanoseconds(age), max(1, maxQueued), Self.uncapped)
        state = OSAllocatedUnfairLock(uncheckedState: State(order: order))
        timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "engf.relay-scheduler"))
        timer.setEventHandler { [weak self] in self?.woke() }
        timer.activate()
    }

    deinit {
        timer.cancel()
        state.withLockUnchecked { engf_relay_order_free($0.order) }
    }

    private static func nanoseconds(_ duration: Duration) -> UInt64 {
        UInt64(max(0, duration.components.seconds)) &* 1_000_000_000 &+ UInt64(max(0, duration.components.attoseconds / 1_000_000_000))
    }

    private static func now() -> UInt64 { DispatchTime.now().uptimeNanoseconds }

    public func newFlow() -> UInt64 {
        state.withLockUnchecked { state in
            defer { state.nextFlow &+= 1 }
            return state.nextFlow
        }
    }

    public func submit(flow: UInt64, priority: ServiceClass?, on queue: DispatchQueue, _ work: @escaping Work) {
        let queued = state.withLockUnchecked { state -> Bool in
            let ticket = state.nextTicket
            guard engf_relay_order_push(state.order, flow, Self.rank(priority), ticket, Self.now()) else { return false }
            state.nextTicket &+= 1
            state.waiting[ticket] = Waiting(queue: queue, work: work)
            return true
        }
        guard queued else {
            queue.async { work {} }
            return
        }
        drain()
    }

    public var waiting: Int { state.withLockUnchecked { engf_relay_order_queued($0.order) } }

    private func drain() {
        let ready = state.withLockUnchecked { state -> [(UInt64, Waiting)] in
            var ready: [(UInt64, Waiting)] = []
            var ticket: UInt64 = 0
            let now = Self.now()
            while engf_relay_order_next(state.order, now, &ticket) {
                if let waiting = state.waiting.removeValue(forKey: ticket) { ready.append((ticket, waiting)) }
            }
            let wakeAt = engf_relay_order_wake_at(state.order)
            if wakeAt != 0, state.wakeAt == 0 || wakeAt < state.wakeAt {
                state.wakeAt = wakeAt
                timer.schedule(deadline: DispatchTime(uptimeNanoseconds: wakeAt), repeating: .never, leeway: .nanoseconds(0))
            }
            return ready
        }
        for (ticket, step) in ready {
            let done: @Sendable () -> Void = { [weak self] in self?.finished(ticket) }
            step.queue.async { step.work(done) }
        }
    }

    private func woke() {
        state.withLockUnchecked { $0.wakeAt = 0 }
        drain()
    }

    private func finished(_ ticket: UInt64) {
        state.withLockUnchecked { engf_relay_order_done($0.order, ticket) }
        drain()
    }

    public static func rank(_ priority: ServiceClass?) -> UInt8 {
        switch priority {
        case .background?: 0
        case .bestEffort?, nil: 1
        case .responsiveData?: 2
        case .signaling?: 3
        case .interactiveVideo?: 4
        case .interactiveVoice?: 5
        }
    }
}
