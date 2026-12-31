import Foundation
import Testing
@testable import ENGFCore

private typealias F = Fx

@Suite("Routes in Rust") struct RouteCoreTests {
    private static func guarded() -> RuleEngine.Configuration {
        var rule = F.rule(.allow)
        rule.routeVia = .interface(name: "utun4"); rule.routeIfUnavailable = .block
        var configuration = RuleEngine.Configuration(rules: [rule], groups: [F.group], mode: .silentAllow)
        configuration.routingEnabled = true
        return configuration
    }

    @Test func routesThatCannotBeReadRefuseTheRules() throws {
        let configuration = Self.guarded()
        #expect(RuleCore(configuration, countryLookup: nil) != nil)
        let changes: [([UInt8]) -> [UInt8]] = [{ Array($0.dropLast()) }, { $0 + [0] }, { _ in [] }]
        for change in changes {
            let core = RuleCore(configuration, countryLookup: nil, alteringRoutes: change)
            #expect(core == nil)
            #expect(RuleEngine(configuration, core: core).evaluate(F.req(host: "a.test"), now: F.t0).action == .deny)
        }
    }

    @Test func aRouteWithoutAnAnswerIsClosed() throws {
        let core = try #require(RuleCore(Self.guarded(), countryLookup: nil))
        #expect(core.decision(1, .init()) == nil)
        #expect(core.decision(0, .init()) == RuleCore.closed && core.decision(9, .init()) == RuleCore.closed)
        for target: UInt8 in 1...4 {
            #expect(core.decision(2, .init(route: 7, class_rule: .max, limit: .max, target: target, is_other: false)) == RuleCore.closed)
        }
        for transport in [TransportProtocol.tcp, .udp, .quic, .icmp] {
            for open in [0, RoutingTable.maxRelays] {
                #expect(RoutingTable.plan(RuleCore.closed, transport: transport, availableInterfaces: ["en0"], relaysOpen: open, rewriteAdmitted: true) == .block)
            }
        }
        #expect(!RoutingTable.allowsDatagram(to: RuleCore.closed, relayTarget: nil))
        #expect(RoutingTable.shouldEnd(F.req(host: "a.test"), relayedWith: RuleCore.closed, in: RuleEngine(Self.guarded()), now: F.t0))
    }

    @Test func aDeniedNameIsToldWithoutARoute() {
        var configuration = Self.guarded()
        configuration.rules[0].routeIfUnavailable = .direct
        configuration.rules.append(F.rule(.deny, server: .host("bad.test")))
        let found = RoutingTable.route(for: F.req(host: "a.test"), alternativeHost: .some("bad.test"), in: RuleEngine(configuration), now: F.t0)
        #expect(found.request.host == "bad.test" && found.decision == nil)
    }

    @Test func canBeAskedByManyThreadsAtOnce() async {
        let engine = RuleEngine(Self.guarded())
        let agreed = await withTaskGroup(of: Bool.self) { group in
            for n in 0..<8 {
                group.addTask {
                    (0..<300).allSatisfy { i in
                        let isLocal = (i + n) % 3 == 0
                        let request = F.req(host: "h\(i).test", ip: isLocal ? "127.0.0.1" : "203.0.113.9")
                        return (RoutingTable.route(for: request, in: engine, now: F.t0)?.target == .interface(name: "utun4")) != isLocal
                    }
                }
            }
            return await group.allSatisfy { $0 }
        }
        #expect(agreed)
    }

    @Test func theProgramsOfAnApplicationShareItsLimit() throws {
        let tool = AppIdentity(name: "tool", path: F.slack.path + "/Contents/Helpers/tool", signing: F.slack.signing, containerBundleID: F.slack.bundleID)
        var configuration = Self.guarded()
        configuration.speedLimits = [SpeedLimit(app: F.slack.ref(), upBytesPerSecond: 1_000)]
        let engine = RuleEngine(configuration)
        let limits = try [F.slack, tool].map { try #require(engine.speedLimit(for: F.req($0))) }
        #expect(tool.id != F.slack.id && limits[0].sharedKey == limits[1].sharedKey)
        let limiter = SpeedLimiter()
        #expect(limits.map { limiter.delay(app: $0.sharedKey, direction: .up, bytes: 250, limit: $0, now: 1) } == [0, 0.25])
        #expect(limits[0].sharedKey != SpeedLimit(app: F.safari.ref(), upBytesPerSecond: 1_000).sharedKey)
    }

    @Test(arguments: [true, false]) func aRouteInAnInactiveGroupIsNoReasonToLookAgain(isActive: Bool) {
        let group = RuleGroup(name: "Mine", isEnabled: isActive)
        var routed = F.rule(.allow, group: group)
        routed.routeVia = .interface(name: "en7")
        let timed = F.rule(.allow, lifetime: .until(F.t0.addingTimeInterval(10)))
        var configuration = RuleEngine.Configuration(rules: [routed, timed], groups: [F.group, group])
        configuration.routingEnabled = true
        let engine = RuleEngine(configuration)
        #expect(engine.hasRelayRules == isActive)
        #expect(engine.moved(since: F.t0, now: F.t0 + 15).contains(.route) == isActive)
    }

    @Test func flowsOnManyThreadsStayUnderOneLimit() async {
        let limiter = SpeedLimiter(), limit = SpeedLimit(app: F.slack.ref(), upBytesPerSecond: 1_000_000)
        let longest = await withTaskGroup(of: TimeInterval.self) { group in
            for _ in 0..<8 {
                group.addTask { (0..<500).map { _ in limiter.delay(app: "a", direction: .up, bytes: 1_000, limit: limit, now: 9) }.max() ?? 0 }
            }
            return await group.reduce(0, max)
        }
        #expect(abs(longest - 3.75) < 0.000_001)
        #expect(limiter.delay(app: "a", direction: .down, bytes: 1_000_000_000, limit: limit, now: 9) == 0)
    }
}
