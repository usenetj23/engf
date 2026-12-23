import Testing
import Foundation
@testable import ENGFCore

@Suite("System observer")
struct SystemObserverTests {
    @Test func parsesProcessAndSocketLines() {
        #expect(NettopParser.parse(line: ",interface,state,bytes_in,bytes_out,") == .header)
        #expect(NettopParser.parse(line: "Google Chrome H.1234,,,10,20,") == .process(name: "Google Chrome H", pid: 1234))
        guard case .socket(let s) = NettopParser.parse(line: "tcp4 192.168.1.221:51294<->17.57.145.140:5223,en0,Established,701563,202272,") else {
            Issue.record("not a socket line"); return
        }
        #expect(s.remoteAddress == "17.57.145.140" && s.remotePort == 5223 && s.localPort == 51294)
        #expect(s.interface == "en0" && s.bytesIn == 701563 && s.bytesOut == 202272 && s.isTCP)
        guard case .socket(let v6) = NettopParser.parse(line: "udp6 2405:4802:33:b330:47b:9a9c:50b:b6e6.64599<->2403:300:a41:c80::2:1.443,en0,,14041,7192,") else {
            Issue.record("not a v6 socket line"); return
        }
        #expect(v6.remoteAddress == "2403:300:a41:c80::2:1" && v6.remotePort == 443)
        guard case .socket(let listen) = NettopParser.parse(line: "tcp6 ::1.8021<->*.*,lo0,Listen,,,") else { Issue.record("not listen"); return }
        #expect(listen.isListening && listen.remoteAddress == nil && listen.localPort == 8021)
        guard case .socket(let wild) = NettopParser.parse(line: "udp4 *:5353<->*:*,en0,,6732089,5646254,") else { Issue.record("not wildcard"); return }
        #expect(wild.remoteAddress == nil && wild.localAddress == nil && wild.localPort == 5353)
    }

    private static func sample(_ lines: [String]) -> [ProcessSample] {
        NettopParser.group(lines.compactMap(NettopParser.parse(line:)))
    }

    private static func connection(_ app: AppIdentity, ip: String) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .filterDisabled, reason: "test"))
    }

    @Test func asksOnlyWhenNoRuleSettlesAndNoNamedRuleExistsForTheApp() {
        let unknown = Self.connection(Fx.node, ip: "203.0.113.24")
        #expect(SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([]), now: Fx.t0))
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([], mode: .silentAllow), now: Fx.t0))
        let byAddress = Fx.rule(.allow, app: .app(Fx.node.ref()), server: .cidr(CIDR("203.0.113.0/24")!))
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([byAddress]), now: Fx.t0))
        let byDomain = Fx.rule(.allow, app: .app(Fx.node.ref()), server: .domain("example.com"))
        #expect(!SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([byDomain]), now: Fx.t0))
        let global = Fx.rule(.deny, server: .domain("tracker.example"))
        let other = Fx.rule(.allow, app: .app(Fx.slack.ref()), server: .domain("slack.com"))
        #expect(SystemObserverBackend.shouldAsk(unknown, engine: Fx.engine([global, other]), now: Fx.t0))
    }

    @Test func aLocalAddressIsNeverHeldForReverseDNS() async throws {
        let backend = SystemObserverBackend()
        await backend.setReverseDNS(true)
        await backend.ingest(Self.sample(["tool.99999,,,0,0,", "tcp4 10.0.0.2:50000<->192.168.1.5:445,en0,Established,10,10,"]))
        var events = backend.connectionEvents.makeAsyncIterator()
        guard case .opened(let c)? = await events.next() else { Issue.record("the local connection was held"); return }
        #expect(c.endpoint.ip == "192.168.1.5" && c.endpoint.host == nil)
    }

    @Test func aQuickStopAndStartKeepsOneNettop() async throws {
        let backend = SystemObserverBackend()
        await backend.start()
        let first = await backend.generation
        _ = try #require(await backend.nettopProcessID)
        await backend.stop()
        await backend.start()
        let secondPID = try #require(await backend.nettopProcessID)
        await backend.nettopEnded(generation: first)
        #expect(await backend.nettopProcessID == secondPID)
        try await Task.sleep(for: .milliseconds(1500))
        #expect(await backend.nettopProcessID == secondPID)
        await backend.stop()
        #expect(await backend.nettopProcessID == nil)
    }

    @Test func socketsOpenAtTheStartAreNeverAskedAboutEvenWhenHeldForReverseDNS() async throws {
        let backend = SystemObserverBackend()
        await backend.setReverseDNS(true)
        await backend.apply(configuration: RuleEngine.Configuration(groups: [Fx.group], mode: .alert))
        let preexisting = "tcp4 10.0.0.2:50000<->203.0.113.24:443,en0,Established,"
        let fresh = "tcp4 10.0.0.2:50001<->203.0.113.25:443,en0,Established,"
        await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1000,100,"]))
        for _ in 0..<3 { await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,"])) }
        await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,", fresh + "10,10,"]))
        for _ in 0..<3 { await backend.ingest(Self.sample(["tool.99999,,,0,0,", preexisting + "1500,100,", fresh + "10,10,"])) }

        var alerts = backend.pendingAlerts.makeAsyncIterator()
        let first = try #require(await alerts.next())
        #expect(first.endpoint.ip == "203.0.113.25")

        var received: UInt64 = 0
        var events = backend.connectionEvents.makeAsyncIterator()
        var opened: Set<String> = []
        while opened.count < 2, let event = await events.next() {
            switch event {
            case .opened(let c): opened.insert(c.endpoint.ip)
            case .traffic(_, _, let bytesReceived, _): received += bytesReceived
            default: break
            }
        }
        #expect(received <= 500)
    }

    @Test func ignoresUnrecognizedSocketRowsWithoutStartingAProcess() {
        let process = NettopParser.parse(line: "com.apple.WebKi.1234,,,0,0,")
        let quic = NettopParser.parse(line: "quic6 2001:db8::1.60860<->2001:db8::2.443,en0,,1200,800,")
        let tcp = NettopParser.parse(line: "tcp4 192.0.2.1:64122<->198.51.100.2:443,en0,Established,4181,6450,")

        #expect(process == .process(name: "com.apple.WebKi", pid: 1234))
        #expect(quic == nil)

        let samples = NettopParser.group([process, quic, tcp].compactMap { $0 })
        #expect(samples.count == 1)
        #expect(samples[0].name == "com.apple.WebKi" && samples[0].pid == 1234)
        #expect(samples[0].sockets.count == 1 && samples[0].sockets[0].remotePort == 443)
    }

    @Test func identicalSocketsAreSummedNotAlternated() {
        let lines = ["udp4 *:*<->*:*,,,100,10,", "udp4 *:*<->*:*,,,5000,20,", "tcp4 10.0.0.2:5<->1.2.3.4:443,en0,Established,7,8,"]
        let sockets = lines.compactMap { line -> SocketSample? in
            if case .socket(let s) = NettopParser.parse(line: line) { return s } else { return nil }
        }
        let merged = NettopLedger.merged(sockets)
        #expect(merged.count == 2)
        #expect(merged[0].bytesIn == 5100 && merged[0].bytesOut == 30)
        #expect(merged[1].bytesIn == 7)
    }

    @Test func observesThisMachine() async {
        let backend = SystemObserverBackend()
        await backend.start()
        let collector = Task { () -> Int in
            var opened = 0
            for await event in backend.connectionEvents {
                if case .opened(let c) = event {
                    opened += 1
                    #expect(!c.endpoint.ip.isEmpty && c.endpoint.port != 0)
                }
                if opened >= 1 { break }
            }
            return opened
        }
        let timeout = Task { try? await Task.sleep(for: .seconds(8)); collector.cancel() }
        let opened = await collector.value
        timeout.cancel()
        await backend.stop()
        print("observer opened events:", opened)
    }

    @Test func trafficTotalsOverTwentySeconds() async {
        guard ProcessInfo.processInfo.environment["ENGF_TRAFFIC_CHECK"] != nil else { return }
        let backend = SystemObserverBackend()
        await backend.start()
        let collector = Task { () -> (UInt64, UInt64) in
            var totalIn: UInt64 = 0, totalOut: UInt64 = 0
            for await sample in backend.trafficSamples { totalIn += sample.bytesIn; totalOut += sample.bytesOut }
            return (totalIn, totalOut)
        }
        try? await Task.sleep(for: .seconds(20))
        collector.cancel()
        let totals = await collector.value
        await backend.stop()
        print("observer totals in/out:", totals.0, totals.1)
    }
}
