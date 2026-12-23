import Foundation
import Testing
@testable import ENGFCore

@Suite("RelayScheduler benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"), .serialized)
struct RelaySchedulerBenchmark {
    private static func microseconds(_ duration: Duration) -> Double {
        Double(duration.components.seconds) * 1e6 + Double(duration.components.attoseconds) / 1e12
    }

    private func measure(flows: Int, steps: Int) async {
        let scheduler = RelayScheduler()
        let ids = (0..<flows).map { _ in scheduler.newFlow() }
        let classes: [ServiceClass?] = [nil, .background, .interactiveVoice, .responsiveData]
        let queues = (0..<min(flows, 8)).map { DispatchQueue(label: "bench\($0)") }
        let group = DispatchGroup()
        let clock = ContinuousClock()
        let started = clock.now
        for index in 0..<steps {
            group.enter()
            let flow = index % flows
            scheduler.submit(flow: ids[flow], priority: classes[flow % classes.count], on: queues[flow % queues.count]) { done in
                done()
                group.leave()
            }
        }
        await withCheckedContinuation { continuation in group.notify(queue: .global()) { continuation.resume() } }
        let total = Self.microseconds(started.duration(to: clock.now))

        let plain = DispatchGroup()
        let plainStarted = clock.now
        for index in 0..<steps {
            plain.enter()
            queues[(index % flows) % queues.count].async { plain.leave() }
        }
        await withCheckedContinuation { continuation in plain.notify(queue: .global()) { continuation.resume() } }
        let base = Self.microseconds(plainStarted.duration(to: clock.now))
        print(String(format: "== %d flows, %d steps: %.3f us per step with the order, %.3f us without, %.3f us added",
                     flows, steps, total / Double(steps), base / Double(steps), (total - base) / Double(steps)))
    }

    @Test func costPerStep() async {
        await measure(flows: 1, steps: 200_000)
        await measure(flows: 50, steps: 200_000)
        await measure(flows: 500, steps: 200_000)
    }
}
