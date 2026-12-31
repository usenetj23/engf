import Foundation
import Testing
@testable import ENGFCore

@Suite("The way of a relay") struct RelayPathTests {
    typealias F = Fx

    final class Driven {
        let relay: Relay
        var change: UInt64 = 1, steps: [Relay.Step] = [], judge: () -> Relay.Verdict = { .admitted }

        init(isTCP: Bool, target: Relay.Target = .direct, fallsBack: Bool = false) {
            relay = Relay(isTCP: isTCP, target: target, fallsBack: fallsBack, limit: nil, limiter: SpeedLimiter())
            go()
            tell(.turn(.start, Relay.Place(link: 0, to: 0)))
        }

        func tell(_ event: Relay.Event) { relay.tell(event, change: change, at: 0); go() }

        func go() {
            while let step = relay.next(change: change, at: 0) {
                steps.append(step)
                switch step {
                case .judge: relay.tell(.judged(judge()), change: change, at: 0)
                case .look: relay.tell(.looked(isOther: true), change: change, at: 0)
                case .askFallback: relay.tell(.fallback(isDirect: false), change: change, at: 0)
                default: break
                }
            }
        }

        var last: Relay.Step? { steps.last }
    }

    static let own = Relay.Place(link: 1, to: 0)

    @Test func aChangeDuringTheJudgementIsJudgedAgain() {
        let driven = Driven(isTCP: true)
        var asked = 0
        #expect(driven.last == .connect(Self.own, sharesPort: false))
        driven.judge = { asked += 1; if asked < 3 { driven.change += 1 }; return .admitted }
        driven.tell(.ready(Self.own))
        #expect(driven.last == .open(Self.own) && asked == 3)
        driven.tell(.opened(isOK: true))
        func chunk() { driven.tell(.appRead(bytes: 10)); driven.tell(.turn(.up, Relay.Place(link: 0, to: 0))) }
        driven.judge = { asked += 1; return .refused }
        chunk()
        #expect(driven.last == .sendChunk(Self.own) && asked == 3)
        driven.tell(.sent(isOK: true))
        driven.change += 1
        chunk()
        #expect(driven.last == .finish(.refused, isRefused: true) && asked == 4)
    }

    @Test func everyAnswerKeepsItsMeaning() {
        func first(_ verdict: Relay.Verdict) -> Relay.Step? {
            let driven = Driven(isTCP: false)
            driven.judge = { verdict }
            driven.tell(.ready(Self.own))
            return driven.last
        }
        #expect(first(.admitted) == .receive(Self.own))
        #expect(first(.refused) == .finish(.refused, isRefused: true))
        #expect(first(.gone) == .close(Self.own, isRefused: false, dropsHeld: true) && first(.moved) == first(.gone))
        #expect(first(.stale) == .finish(.unreachable, isRefused: false))
        let routed = Driven(isTCP: true, target: .proxy, fallsBack: true)
        #expect(Array(routed.steps.suffix(2)) == [.connect(Self.own, sharesPort: false), .pause(120, .ready, Self.own)])
        routed.tell(.waiting(Self.own, isRefusal: true))
        #expect(routed.steps.contains(.goDirect(isRefused: false)) && routed.last == .connect(Relay.Place(link: 2, to: 0), sharesPort: false))
    }

    @Test func datagramsGoToTheirDestinations() {
        let driven = Driven(isTCP: false, target: .otherServer)
        driven.tell(.opened(isOK: true))
        driven.relay.readOut(to: [0, 7, 0], bytes: [1, 2, 3], change: 1, at: 0)
        driven.go()
        driven.tell(.turn(.batch, Relay.Place(link: 0, to: 0)))
        #expect(driven.relay.knows(7) && !driven.relay.knows(8))
        driven.steps = []
        driven.tell(.ready(Self.own))
        #expect(driven.steps.filter { if case .sendDatagram = $0 { true } else { false } } == [.sendDatagram(0, Self.own), .sendDatagram(2, Self.own)])
        driven.tell(.failed(Relay.Place(link: 2, to: 7)))
        #expect(driven.steps.contains(.askFallback(7)) && driven.steps.contains(.close(Relay.Place(link: 2, to: 7), isRefused: false, dropsHeld: true)))
    }

    @Test func questionsNameTheirDestinationAndItsWay() {
        let driven = Driven(isTCP: false, target: .otherServer)
        #expect(driven.steps.contains(.judge(Self.own, path: .otherServer, isRouted: true, isActive: false)))
        driven.tell(.opened(isOK: true))
        driven.relay.readOut(to: [7], bytes: [1], change: 1, at: 0)
        driven.go()
        driven.tell(.turn(.batch, Relay.Place(link: 0, to: 0)))
        #expect(driven.steps.contains(.look(7)))

        let plain = Driven(isTCP: false)
        plain.tell(.ready(Self.own))
        plain.tell(.opened(isOK: true))
        plain.relay.readOut(to: [7], bytes: [1], change: 1, at: 0)
        plain.go()
        plain.tell(.turn(.batch, Relay.Place(link: 0, to: 0)))
        #expect(plain.steps.contains(.judge(Relay.Place(link: 2, to: 7), path: .itself, isRouted: false, isActive: false)))
        #expect(plain.steps.contains(.connect(Relay.Place(link: 2, to: 7), sharesPort: true)))
    }

    @Test func everyEventKeepsItsMeaning() {
        func open(isTCP: Bool, target: Relay.Target = .direct) -> Driven {
            let driven = Driven(isTCP: isTCP, target: target)
            driven.tell(.ready(Self.own))
            driven.tell(.opened(isOK: true))
            driven.steps = []
            return driven
        }
        let udp = open(isTCP: false)
        udp.tell(.arrived(Self.own, bytes: nil))
        #expect(udp.steps.isEmpty)
        udp.tell(.arrived(Self.own, bytes: 0))
        #expect(udp.steps == [.receive(Self.own)])

        let last = open(isTCP: true), failed = open(isTCP: true)
        last.tell(.serverRead(bytes: 0, isLast: true, isFailed: false))
        #expect(last.steps == [.endWriting])
        failed.tell(.serverRead(bytes: 0, isLast: false, isFailed: true))
        #expect(failed.last == .finish(.quiet, isRefused: false))

        let stale = open(isTCP: true), kept = open(isTCP: true)
        kept.tell(.changed(isRouteKept: true))
        #expect(!kept.steps.contains { if case .finish = $0 { true } else { false } })
        stale.tell(.changed(isRouteKept: false))
        #expect(stale.last == .finish(.stale, isRefused: false))

        let waiting = Driven(isTCP: false, target: .interface)
        waiting.tell(.waiting(Self.own, isRefusal: false))
        waiting.steps = []
        waiting.tell(.preparing(Self.own))
        waiting.tell(.woke(.grace, Self.own))
        #expect(waiting.steps.isEmpty)
        waiting.tell(.woke(.ready, Self.own))
        #expect(waiting.last == .finish(.refused, isRefused: false))
    }

    @Test func aRelayKeepsTheLimitOfItsApplication() {
        let limit = SpeedLimit(app: F.slack.ref(), downBytesPerSecond: 40_000, upBytesPerSecond: 1_000)
        let relay = Relay(isTCP: true, target: .direct, fallsBack: false, limit: limit, limiter: SpeedLimiter())
        var steps: [Relay.Step] = []
        for event: Relay.Event in [.turn(.start, Relay.Place(link: 0, to: 0)), .judged(.admitted), .ready(Self.own), .judged(.admitted), .opened(isOK: true), .appRead(bytes: 1_250)] {
            while let step = relay.next(change: 1, at: 0) { steps.append(step); if case .judge = step { break } }
            relay.tell(event, change: 1, at: 0)
        }
        while let step = relay.next(change: 1, at: 0) { steps.append(step) }
        #expect(steps.contains(.readServer(upTo: 10_000)) && steps.last == .pause(1, .up, Relay.Place(link: 0, to: 0)))
    }

    @Test func withoutARouteTheModeDecides() {
        let tunnel = NetworkInterface(name: "utun4", kind: .vpn), wifi = NetworkInterface(name: "en0", kind: .wifi)
        var inside = F.rule(.allow)
        inside.condition.interface = .kind(.vpn)
        let engine = RuleEngine(FilterConfiguration(rules: [inside], groups: [F.group], mode: .silentDeny))
        let request = ConnectionRequest(app: F.slack, host: "a.example", ip: "93.184.216.34", port: 443, transport: .tcp, interface: tunnel)
        let ways = [RouteExit(interface: tunnel, by: .system), RouteExit(interface: wifi, by: .system)]
        #expect(RoutingTable.admittedExits(request, among: ways, in: engine, now: F.t0) == [ways[0]])
    }

    @Test func aPassLastsAsLongAsItsConnection() {
        let passes = RelayPasses()
        func holds(_ address: String, _ name: String? = nil, port: UInt16 = 443, isUDP: Bool = false, on interface: String = "en0") -> Bool {
            passes.holds(address: address, name: name, port: port, isUDP: isUDP, interface: interface)
        }
        let pinned = passes.add(host: "2001:DB8::1", port: 443, isUDP: false, interfaces: nil)
        let other = passes.add(host: "2001:db8::1", port: 443, isUDP: false, interfaces: ["en0"])
        #expect(holds("2001:db8:0::1", on: "utun4"))
        #expect(!holds("2001:db8::1", isUDP: true) && !holds("2001:db8::1", port: 80) && !holds("2001:db8::2"))
        passes.remove(pinned)
        passes.remove(pinned)
        #expect(holds("2001:db8::1") && !holds("2001:db8::1", on: "en1"))
        passes.remove(other)
        #expect(!holds("2001:db8::1"))
        _ = passes.add(host: "Proxy.Example.", port: 1080, isUDP: false, interfaces: ["en0"])
        #expect(holds("203.0.113.7", "proxy.example", port: 1080) && !holds("203.0.113.7", "other.example", port: 1080))
    }

    @Test func theKillSwitchIsNotAskedTwice() {
        let engine = RuleEngine({ var c = FilterConfiguration(rules: [], groups: [F.group], mode: .silentAllow); c.vpnKillSwitch = true; return c }())
        var request = ConnectionRequest(app: F.slack, host: "a.example", ip: "93.184.216.34", port: 443, transport: .tcp, interface: .wifi)
        #expect(engine.evaluate(request, now: F.t0).action == .deny)
        request.isRelayed = true
        #expect(engine.evaluate(request, now: F.t0).action == .allow)
        #expect(ServerNameSniffer.denial(of: request, named: "other.example", engine: engine, now: F.t0) == nil)
        #expect(!OpenFlowCut.applies(to: request, new: engine, old: engine, now: F.t0))
        request.isRelayed = false
        #expect(ServerNameSniffer.denial(of: request, named: "other.example", engine: engine, now: F.t0)?.action == .deny)
    }

    @Test func whatWasReadBeforeAChangeIsReadAgain() {
        let resolver = InterfaceResolver()
        let before = resolver.interface(routingTo: "127.0.0.1")
        resolver.forget()
        #expect(resolver.interface(routingTo: "127.0.0.1") == before && before?.kind == .loopback)
    }

    @Test func oneReadingServesAllWhoAskAtOnce() {
        let reading = SharedReading<Int>()
        var change: UInt64 = 1, now = Duration.zero, reads = 0
        func value() -> Int { reading.value(change: { change }, now: { now }) { reads += 1; return reads } }
        #expect(value() == 1 && value() == 1)
        change += 1
        #expect(value() == 2 && value() == 2)
        now += .milliseconds(99)
        #expect(value() == 2)
        now += .milliseconds(1)
        #expect(value() == 3)
        change += 1
        let noticing = reading.value(change: { change }, now: { now }, read: { change += 1; return 9 })
        #expect(noticing == 9)
        #expect(value() == 4)
    }
}
