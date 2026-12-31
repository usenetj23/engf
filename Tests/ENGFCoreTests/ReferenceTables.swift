import Foundation
@testable import ENGFCore


final class ReferenceFlowTable {
    private static let idleAge: TimeInterval = 600, lookAgain: TimeInterval = 30
    private var flows: [FlowNumber: (heard: TimeInterval, isCut: Bool)] = [:]
    private var told: Set<FlowNumber> = []
    private var nextLook = -TimeInterval.infinity
    private let capacity: Int

    init(capacity: Int) { self.capacity = max(1, capacity) }

    func heard(_ flow: FlowNumber, now: TimeInterval) -> [FlowNumber] {
        if let known = flows[flow] {
            flows[flow] = (max(known.heard, now), known.isCut)
            return []
        }
        let evicted = flows.count >= capacity ? makeRoom(now) : []
        flows[flow] = (now, false)
        return evicted
    }

    private func makeRoom(_ now: TimeInterval) -> [FlowNumber] {
        var ages = flows.map { (at: $0.value.heard, flow: $0.key) }
        if flows.count < capacity * 2 {
            guard now >= nextLook else { return [] }
            ages = flows.filter { $0.value.isCut || now - $0.value.heard >= Self.idleAge }
                .map { (at: $0.value.isCut ? -.infinity : $0.value.heard, flow: $0.key) }
            guard !ages.isEmpty else { nextLook = now + Self.lookAgain; return [] }
        }
        let evicted = ages.sorted { ($0.at, $0.flow) < ($1.at, $1.flow) }.prefix(max(1, capacity / 8)).map(\.flow)
        for flow in evicted { flows[flow] = nil }
        return evicted
    }

    func cut(_ flow: FlowNumber) -> Bool {
        guard flows[flow] != nil else { return false }
        flows[flow]?.isCut = true
        return told.insert(flow).inserted
    }

    func isToldClosed(_ flow: FlowNumber) -> Bool { told.contains(flow) }

    func forget(_ flow: FlowNumber) -> Bool {
        flows[flow] = nil
        return told.remove(flow) == nil
    }
}

final class ReferenceFlowLedger {
    enum Step { case pass(Int), linger(Int), letGo }

    private static let handOffAge: TimeInterval = 10, closedWindow: TimeInterval = 5
    private static let steps = 16 << 10 ... 16 << 20
    private var progress: [FlowNumber: (received: Int?, sent: Int?, began: TimeInterval)] = [:]
    private var counted: [FlowNumber: (received: UInt64, sent: UInt64)] = [:]
    private var closed: [FlowNumber: TimeInterval] = [:]
    private let closedLimit: Int

    init(closedLimit: Int) { self.closedLimit = closedLimit }

    var openFlows: Set<FlowNumber> { Set(progress.keys).union(Set(counted.keys).subtracting(closed.keys)) }

    func start(_ flow: FlowNumber, now: TimeInterval, outbound: Bool) { progress[flow] = (0, outbound ? 0 : nil, now) }
    func counts(_ flow: FlowNumber, outbound: Bool) -> Bool { (outbound ? progress[flow]?.sent : progress[flow]?.received) != nil }

    func pass(_ flow: FlowNumber, offset: Int, count: Int, outbound: Bool, now: TimeInterval, sniffing: Bool, inspecting: Bool) -> Step {
        var at = progress[flow] ?? (nil, nil, now)
        if outbound { at.sent = max(at.sent ?? 0, offset + count) } else { at.received = max(at.received ?? 0, offset + count) }
        progress[flow] = at
        let isDue = now - at.began >= Self.handOffAge
        let step = max(count, min(max(offset / 8, Self.steps.lowerBound), Self.steps.upperBound))
        if isDue, inspecting { return .linger(max(step, Self.steps.upperBound)) }
        return isDue && !sniffing ? .letGo : .pass(step)
    }

    func report(_ flow: FlowNumber, totalIn: UInt64, totalOut: UInt64, closing: Bool, counts: Bool) -> (received: UInt64, sent: UInt64) {
        let seen = progress[flow]
        if closing { progress[flow] = nil }
        guard counts else { return (0, 0) }
        let before = counted[flow] ?? (0, 0)
        let after = (received: max(totalIn, UInt64(seen?.received ?? 0), before.received), sent: max(totalOut, UInt64(seen?.sent ?? 0), before.sent))
        counted[flow] = after
        return (after.received - before.received, after.sent - before.sent)
    }

    func close(_ flow: FlowNumber, now: TimeInterval) -> Bool {
        let isFull = closed.count >= closedLimit
        if isFull {
            for flow in closed.keys { counted[flow] = nil }
            closed.removeAll()
        }
        closed[flow] = now
        return isFull
    }

    func prune(now: TimeInterval) -> [FlowNumber] {
        let old = closed.filter { now - $0.value > Self.closedWindow }.map(\.key)
        for flow in old { (closed[flow], counted[flow]) = (nil, nil) }
        return old
    }

    func forget(_ flow: FlowNumber) { (progress[flow], counted[flow], closed[flow]) = (nil, nil, nil) }
}
