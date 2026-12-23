import Foundation
import Testing
@testable import ENGFCore

@Suite("RelayScheduler")
struct RelaySchedulerTests {
    private final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var ran: [String] = []
        private var dones: [String: @Sendable () -> Void] = [:]
        func record(_ name: String, done: @escaping @Sendable () -> Void) { lock.withLock { ran.append(name); dones[name] = done } }
        var order: [String] { lock.withLock { ran } }
        func finish(_ name: String) { lock.withLock { dones.removeValue(forKey: name) }?() }
    }

    private static func wait(until condition: () -> Bool) async {
        for _ in 0..<500 where !condition() { try? await Task.sleep(for: .milliseconds(2)) }
    }

    @Test func voiceOutranksBestEffortAndBackground() {
        #expect(RelayScheduler.rank(.interactiveVoice) > RelayScheduler.rank(.interactiveVideo))
        #expect(RelayScheduler.rank(.interactiveVideo) > RelayScheduler.rank(.responsiveData))
        #expect(RelayScheduler.rank(nil) == RelayScheduler.rank(.bestEffort))
        #expect(RelayScheduler.rank(.background) < RelayScheduler.rank(nil))
        #expect(RelayScheduler.rank(.signaling) == RelayScheduler.uncapped)
        #expect(RelayScheduler.rank(.responsiveData) < RelayScheduler.uncapped)
    }

    @Test func aStepRunsAtOnceWhenNothingWaits() async {
        let scheduler = RelayScheduler(capacity: 4)
        let log = Log()
        scheduler.submit(flow: scheduler.newFlow(), priority: nil, on: .global()) { done in log.record("a", done: done) }
        await Self.wait { log.order == ["a"] }
        #expect(log.order == ["a"])
        #expect(scheduler.waiting == 0)
    }

    @Test func waitingStepsRunByPriorityAndInOrderWithinAFlow() async {
        let scheduler = RelayScheduler(capacity: 1, lease: .seconds(60))
        let log = Log()
        let queue = DispatchQueue(label: "test")
        let bulk = scheduler.newFlow(), sync = scheduler.newFlow(), backup = scheduler.newFlow()
        scheduler.submit(flow: bulk, priority: nil, on: queue) { log.record("bulk1", done: $0) }
        await Self.wait { log.order.count == 1 }
        scheduler.submit(flow: backup, priority: .background, on: queue) { log.record("backup1", done: $0) }
        scheduler.submit(flow: bulk, priority: nil, on: queue) { log.record("bulk2", done: $0) }
        scheduler.submit(flow: sync, priority: .responsiveData, on: queue) { log.record("sync1", done: $0) }
        scheduler.submit(flow: sync, priority: .responsiveData, on: queue) { log.record("sync2", done: $0) }
        #expect(scheduler.waiting == 4)
        for name in ["bulk1", "sync1", "sync2", "bulk2"] {
            let count = log.order.count
            log.finish(name)
            await Self.wait { log.order.count == count + 1 }
        }
        log.finish("backup1")
        #expect(log.order == ["bulk1", "sync1", "sync2", "bulk2", "backup1"])
        #expect(scheduler.waiting == 0)
    }

    @Test func voiceStartsAtOnceWhileThePlacesAreHeld() async {
        let scheduler = RelayScheduler(capacity: 2, lease: .seconds(60))
        let log = Log()
        for index in 0..<10 {
            scheduler.submit(flow: scheduler.newFlow(), priority: index.isMultiple(of: 2) ? .background : nil, on: .global()) {
                log.record("bulk\(index)", done: $0)
            }
        }
        await Self.wait { log.order.count == 2 }
        #expect(scheduler.waiting == 8)
        for priority in [ServiceClass.interactiveVoice, .interactiveVideo, .signaling] {
            scheduler.submit(flow: scheduler.newFlow(), priority: priority, on: .global()) { log.record(priority.rawValue, done: $0) }
        }
        await Self.wait { log.order.count == 5 }
        #expect(Set(log.order.suffix(3)) == ["interactiveVoice", "interactiveVideo", "signaling"])
        #expect(scheduler.waiting == 8)
    }

    @Test func aStepThatNeverReportsBackHoldsItsPlaceOnlyForTheLease() async {
        let scheduler = RelayScheduler(capacity: 1, lease: .milliseconds(30))
        let log = Log()
        let flow = scheduler.newFlow()
        scheduler.submit(flow: flow, priority: nil, on: .global()) { log.record("stuck", done: $0) }
        scheduler.submit(flow: scheduler.newFlow(), priority: nil, on: .global()) { log.record("next", done: $0) }
        await Self.wait { log.order.count == 2 }
        #expect(log.order == ["stuck", "next"])
    }

    @Test func aFullQueueRunsTheStepAtOnce() async {
        let scheduler = RelayScheduler(capacity: 1, lease: .seconds(60), maxQueued: 1)
        let log = Log()
        scheduler.submit(flow: scheduler.newFlow(), priority: nil, on: .global()) { log.record("first", done: $0) }
        await Self.wait { log.order.count == 1 }
        scheduler.submit(flow: scheduler.newFlow(), priority: nil, on: .global()) { log.record("queued", done: $0) }
        scheduler.submit(flow: scheduler.newFlow(), priority: nil, on: .global()) { log.record("overflow", done: $0) }
        await Self.wait { log.order.count == 2 }
        #expect(log.order == ["first", "overflow"])
        #expect(scheduler.waiting == 1)
    }
}
