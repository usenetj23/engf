import Foundation
import Testing
@testable import ENGFCore

@Suite("Reverse DNS")
struct ReverseDNSTests {
    @Test func socketAddressesCarryTheirOwnLength() throws {
        let v4 = try #require(ReverseDNS.socketAddress(for: "192.0.2.1"))
        #expect(Int(v4.length) == MemoryLayout<sockaddr_in>.size)
        #expect(v4.storage.ss_family == sa_family_t(AF_INET))
        #expect(v4.storage.ss_len == UInt8(MemoryLayout<sockaddr_in>.size))

        let v6 = try #require(ReverseDNS.socketAddress(for: "2001:db8::1"))
        #expect(Int(v6.length) == MemoryLayout<sockaddr_in6>.size)
        #expect(v6.storage.ss_family == sa_family_t(AF_INET6))
    }

    @Test func invalidAddressesAreRejected() {
        #expect(ReverseDNS.socketAddress(for: "not an ip") == nil)
        #expect(ReverseDNS.socketAddress(for: "") == nil)
    }

    @Test func loopbackResolvesWithoutCrashing() async {
        #expect(await ReverseDNS.lookup(ip: "127.0.0.1") != nil)
        _ = await ReverseDNS.lookup(ip: "::1")
    }

    @Test func theGateRunsAFewAtOnceQueuesSomeAndRefusesTheRest() {
        final class Done: @unchecked Sendable {
            let lock = NSLock()
            var callbacks: [@Sendable () -> Void] = []
            var started = 0
            func add(_ done: @escaping @Sendable () -> Void) { lock.withLock { started += 1; callbacks.append(done) } }
            func finishFirst() { let done = lock.withLock { callbacks.removeFirst() }; done() }
        }
        let jobs = Done()
        let gate = LookupGate(running: 2, waiting: 1)
        let accepted = (0..<4).map { _ in gate.submit { jobs.add($0) } }
        #expect(accepted == [true, true, true, false])
        #expect(jobs.started == 2 && gate.counts.running == 2 && gate.counts.waiting == 1)
        jobs.finishFirst()
        #expect(jobs.started == 3 && gate.counts.running == 2 && gate.counts.waiting == 0)
        #expect(gate.submit { jobs.add($0) })
        jobs.finishFirst()
        #expect(jobs.started == 4 && gate.counts.running == 2 && gate.counts.waiting == 0)
        jobs.finishFirst(); jobs.finishFirst()
        #expect(gate.counts.running == 0 && gate.counts.waiting == 0)
    }

    @Test func aLongQueueRunsEveryJobInOrder() {
        final class Order: @unchecked Sendable {
            let lock = NSLock()
            var ran: [Int] = []
            var pending: [@Sendable () -> Void] = []
        }
        let order = Order()
        let gate = LookupGate(running: 1, waiting: 100)
        for i in 0..<50 { _ = gate.submit { done in order.lock.withLock { order.ran.append(i); order.pending.append(done) } } }
        while let done = order.lock.withLock({ order.pending.isEmpty ? nil : order.pending.removeFirst() }) { done() }
        #expect(order.ran == Array(0..<50))
        #expect(gate.counts.running == 0 && gate.counts.waiting == 0)
    }

    @Test func manyLookupsAtOnceAreBoundedAndAllAnswer() async {
        let results = await withTaskGroup(of: ReverseDNS.Lookup.self) { group in
            for _ in 0..<(ReverseDNS.concurrentLookups * 4) { group.addTask { await ReverseDNS.lookupUnlessBusy(ip: "127.0.0.1") } }
            return await group.reduce(into: [ReverseDNS.Lookup]()) { $0.append($1) }
        }
        #expect(results.allSatisfy { $0 != .busy })
    }
}
