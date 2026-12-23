import Foundation
import Testing
@testable import ENGFCore

@Suite("Traffic coalescer") struct TrafficCoalescerTests {
    private let t0 = Date(timeIntervalSince1970: 1_000)
    private let app = AppIdentity(name: "Safari", path: "/Applications/Safari.app", signing: CodeSigning(kind: .appleSystem), id: "com.apple.Safari")

    private func describe(_ events: [FilterIPC.Event]) -> [String] {
        events.map { event in
            switch event {
            case .traffic(let id, let sent, let received, _): "traffic \(id) \(sent)/\(received)"
            case .sample(let app, let bytesIn, let bytesOut, _): "sample \(app.id) \(bytesIn)/\(bytesOut)"
            case .closed(let id, _): "closed \(id)"
            case .alertClosed: "alertClosed"
            default: "other"
            }
        }
    }

    @Test func trafficAndSamplesAreSummedAndReleasedOncePerInterval() {
        var coalescer = TrafficCoalescer()
        for second in 0..<3 {
            let at = t0.addingTimeInterval(Double(second))
            let taken = [coalescer.add(.traffic(id: "a", bytesSent: 10, bytesReceived: 100, at: at)),
                         coalescer.add(.traffic(id: "b", bytesSent: 1, bytesReceived: 2, at: at)),
                         coalescer.add(.sample(app: app, bytesIn: 102, bytesOut: 11, at: at))]
            #expect(taken == [true, true, true])
        }
        #expect(coalescer.count == 3)
        let held = coalescer.merge(into: [], releasingAll: false)
        #expect(held.isEmpty)
        let out = coalescer.merge(into: [], releasingAll: true)
        #expect(describe(out) == ["traffic a 30/300", "traffic b 3/6", "sample com.apple.Safari 306/33"])
        if case .traffic(_, _, _, let at) = out.first { #expect(at == t0.addingTimeInterval(2)) } else { Issue.record("no traffic") }
        #expect(coalescer.isEmpty)
    }

    @Test func otherEventsAreLeftToTheCallerAndKeepTheirOrder() {
        var coalescer = TrafficCoalescer()
        let taken = [coalescer.add(.closed(id: "a", at: t0)), coalescer.add(.alertClosed(id: UUID()))]
        #expect(taken == [false, false])
        let batch: [FilterIPC.Event] = [.alertClosed(id: UUID()), .closed(id: "x", at: t0)]
        let out = coalescer.merge(into: batch, releasingAll: true)
        #expect(describe(out) == ["alertClosed", "closed x"])
    }

    @Test func theBytesOfAClosingConnectionGoJustBeforeItsClose() {
        var coalescer = TrafficCoalescer()
        _ = coalescer.add(.traffic(id: "a", bytesSent: 5, bytesReceived: 6, at: t0))
        _ = coalescer.add(.traffic(id: "b", bytesSent: 7, bytesReceived: 8, at: t0))
        let out = coalescer.merge(into: [.alertClosed(id: UUID()), .closed(id: "a", at: t0)], releasingAll: false)
        #expect(describe(out) == ["alertClosed", "traffic a 5/6", "closed a"])
        #expect(coalescer.count == 1)
        let rest = coalescer.merge(into: [], releasingAll: true)
        #expect(describe(rest) == ["traffic b 7/8"])
    }

    @Test func aSumNeverWrapsAround() {
        var coalescer = TrafficCoalescer()
        _ = coalescer.add(.traffic(id: "a", bytesSent: .max, bytesReceived: 1, at: t0))
        _ = coalescer.add(.traffic(id: "a", bytesSent: 2, bytesReceived: 1, at: t0))
        let out = coalescer.merge(into: [], releasingAll: true)
        #expect(describe(out) == ["traffic a \(UInt64.max)/2"])
    }
}
