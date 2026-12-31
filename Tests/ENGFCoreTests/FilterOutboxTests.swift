import Foundation
import Testing
@testable import ENGFCore

@Suite("Messages of the filter") struct FilterOutboxTests {
    static func line(_ event: FilterIPC.Event) -> String {
        switch event {
        case .opened(let c): "opened \(c.id)"
        case .traffic(let id, let sent, let received, let at): "traffic \(id) \(sent)/\(received) \(at.timeIntervalSinceReferenceDate)"
        case .sample(let app, let received, let sent, let at): "sample \(app.id) \(app.name) \(received)/\(sent) \(at.timeIntervalSinceReferenceDate)"
        case .appSample(let id, let received, let sent, let at): "by id \(id) \(received)/\(sent) \(at.timeIntervalSinceReferenceDate)"
        case .closed(let id, let at): "closed \(id) \(at.timeIntervalSinceReferenceDate)"
        case .alert(let alert): "alert \(alert.id)"
        case .alertClosed(let id): "alertClosed \(id)"
        case .configurationFault(let fault): "fault \(fault.kind) \(fault.reason)"
        case .configurationReverted(let notice): "reverted \(notice.id)"
        default: "other"
        }
    }

    private static func opened(_ id: String) -> Connection {
        var connection = StoreTests.fixtures().flow
        connection.id = id
        return connection
    }

    private static func alert() -> PendingAlert {
        let flow = StoreTests.fixtures().flow
        return PendingAlert(createdAt: at, app: flow.app, endpoint: flow.endpoint, direction: .outgoing, interface: flow.interface, pid: 1)
    }

    enum Step { case add(FilterIPC.Event, again: Bool = false), take, release, newApp, wait(TimeInterval) }

    static func run(_ steps: [Step], limit: Int) -> [[String]]? {
        let new = FilterOutbox(limit: limit)
        var old = ReferenceOutbox(limit: limit), now: TimeInterval = 100, out: [[String]] = []
        for step in steps {
            switch step {
            case .add(let event, let again): new.add(event, again: again); old.add(event, again: again)
            case .release: new.release(at: now); old.release(at: now)
            case .newApp: new.newApp(); old.newApp()
            case .wait(let seconds): now += seconds
            case .take:
                let (a, b) = (new.take(at: now).map(line), old.take(at: now).map(line))
                guard a == b else { Issue.record("\(zip(a, b).first { $0 != $1 }.map { "\($0)" } ?? "\(a.count) for \(b.count)")"); return nil }
                out.append(a)
            }
            guard new.waits == old.waits else { Issue.record("waits \(new.waits)"); return nil }
        }
        now += 2
        guard new.take(at: now).map(line) == old.take(at: now).map(line), new.count == 0 else { Issue.record("\(new.count) left"); return nil }
        return out
    }

    private static let at = Date(timeIntervalSinceReferenceDate: 1_000)

    static func random(_ random: inout some RandomNumberGenerator, steps count: Int, takes: Int) -> [Step] {
        var steps: [Step] = [], open: [String] = [], alerts: [UUID] = []
        let kinds: [ConfigurationFault.Kind] = [.keyUnavailable, .unusableSaved, .keyLate, .notSaved, .blocklistsMissing]
        for index in 0..<count {
            let at = at + Double.random(in: 0...50, using: &random)
            switch Int.random(in: 0..<100, using: &random) {
            case 0..<20:
                let connection = opened("c\(Int.random(in: 0..<40, using: &random))")
                open.append(connection.id)
                steps.append(.add(.opened(connection)))
            case 20..<50:
                let id = open.randomElement(using: &random) ?? "unknown"
                steps.append(.add(.traffic(id: id, bytesSent: .random(in: 0...3, using: &random) == 0 ? .max : 5, bytesReceived: UInt64(index), at: at)))
            case 50..<65:
                var app = [Fx.slack, Fx.safari, Fx.node].randomElement(using: &random) ?? Fx.node
                if Int.random(in: 0..<4, using: &random) == 0 { app.name += " \(Int.random(in: 0..<3, using: &random))" }
                steps.append(.add(.sample(app: app, bytesIn: UInt64(index), bytesOut: 1, at: at)))
            case 65..<80:
                guard !open.isEmpty else { continue }
                steps.append(.add(.closed(id: open.remove(at: .random(in: 0..<open.count, using: &random)), at: at)))
            case 80..<86:
                let alert = alert()
                alerts.append(alert.id)
                steps.append(.add(.alert(alert), again: Bool.random(using: &random)))
            case 86..<90: if let id = alerts.popLast() { steps.append(.add(.alertClosed(id: id))) }
            case 90..<93: steps.append(.add(.configurationFault(ConfigurationFault(kind: kinds.randomElement(using: &random) ?? .notSaved, reason: "\(index)"))))
            case 93..<95: steps.append(.add(.configurationReverted(RevertNotice(id: UUID(), kinds: [], at: at))))
            case 95: steps.append(.newApp)
            case 96: steps.append(.release)
            default: steps.append(.wait(.random(in: 0...1.2, using: &random)))
            }
            if Int.random(in: 0..<takes, using: &random) == 0 { steps.append(.take) }
        }
        return steps
    }

    @Test(arguments: [(12, 6), (12, 60), (40, 25), (5_000, 40)]) func everyMessageGoesOutAsBefore(limit: Int, takes: Int) {
        var random = SystemRandomNumberGenerator()
        for _ in 0..<150 {
            guard Self.run(Self.random(&random, steps: 400, takes: takes), limit: limit) != nil else { return }
        }
    }

    @Test func withoutAnAppNoMoreThanTheLimitIsKept() {
        let limit = FilterLimits.ipcBuffer
        let steps: [Step] = (0..<40_000).map { n in
            switch n % 4 {
            case 0: .add(.closed(id: "c\(n)", at: Self.at))
            case 1, 2: .add(.traffic(id: "c\(n % 9_000)", bytesSent: 1, bytesReceived: 1, at: Self.at))
            default: .add(.configurationReverted(RevertNotice(id: UUID(), kinds: [], at: Self.at + Double(n))))
            }
        }
        #expect(Self.run(steps + [.take], limit: limit)?.first?.count ?? 0 <= limit * 2)
        let outbox = FilterOutbox()
        for case .add(let event, _) in steps { outbox.add(event); if outbox.count > limit * 2 + 8 { Issue.record("\(outbox.count) kept"); return } }
    }

    @Test func twoSpellingsOfAProgramAreOne() throws {
        var composed = Fx.node, decomposed = Fx.node
        (composed.id, decomposed.id) = ("caf\u{e9}", "cafe\u{301}")
        let sample = { (app: AppIdentity) in Step.add(.sample(app: app, bytesIn: 1, bytesOut: 1, at: Self.at)) }
        let sent = try #require(Self.run([sample(composed), sample(decomposed), .take, .wait(1), sample(composed), .take], limit: 100))
        #expect(sent.map(\.count) == [1, 1])
        #expect(sent.last?.first?.hasPrefix("by id") == true)
    }

    @Test func whatCannotBeEncodedHidesNoProgram() throws {
        let outbox = FilterOutbox(limit: 4)
        func decoded(_ data: Data?) throws -> [String] { try JSONDecoder().decode([FilterIPC.Event].self, from: #require(data)).map(Self.line) }
        outbox.add(.sample(app: Fx.node, bytesIn: 1, bytesOut: 1, at: Date(timeIntervalSinceReferenceDate: .infinity)))
        for id in ["a", "b", "c"] { outbox.add(.traffic(id: id, bytesSent: 1, bytesReceived: 1, at: Self.at)) }
        outbox.add(.sample(app: Fx.node, bytesIn: 2, bytesOut: 2, at: Self.at))
        let batch = outbox.batch(at: 100)
        #expect(batch.leftOut == 1)
        let sent = try decoded(batch.data)
        #expect(sent.contains { $0.hasPrefix("sample") } && !sent.contains { $0.hasPrefix("by id") })
        outbox.add(.sample(app: Fx.node, bytesIn: 3, bytesOut: 3, at: Self.at))
        let next = outbox.batch(at: 102)
        #expect(try next.leftOut == 0 && decoded(next.data).first?.hasPrefix("sample") == true)
        #expect(outbox.batch(at: 104) == (nil, 0))
    }

    @Test func opensBeforeBytesBeforeCloseAndAlertBeforeItsEnd() {
        let alert = Self.alert()
        let steps: [Step] = [.release, .add(.alert(alert)), .add(.alertClosed(id: alert.id)), .add(.opened(Self.opened("a"))),
                             .add(.traffic(id: "a", bytesSent: 1, bytesReceived: 2, at: Self.at)), .add(.traffic(id: "a", bytesSent: 1, bytesReceived: 2, at: Self.at)),
                             .add(.traffic(id: "b", bytesSent: 1, bytesReceived: 2, at: Self.at)), .add(.closed(id: "a", at: Self.at)), .take, .wait(1), .take]
        #expect(Self.run(steps, limit: 100) == [["alert \(alert.id)", "alertClosed \(alert.id)", "opened a", "traffic a 2/4 1000.0", "closed a 1000.0"], ["traffic b 1/2 1000.0"]])
    }
}
