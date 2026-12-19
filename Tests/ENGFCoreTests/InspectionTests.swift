import Foundation
import Testing
@testable import ENGFCore

@Suite("Inspection of live flows")
struct InspectionTests {
    private func ascii(_ text: String) -> [UInt8] { Array(text.utf8) }

    private static let curlRequest = Array("GET /x HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.7.1\r\nAccept: */*\r\n\r\n".utf8)
    private static let curlSID = 1_000_020

    private func engine(rules: [String]? = nil, drop: Set<Int> = [], prevents: Bool = false) -> InspectionEngine {
        let lines = rules ?? PacketRuleCatalog.all.filter { PacketRuleCatalog.liveDefaults.contains($0.sid) }.map(\.line)
        return InspectionEngine(InspectionSettings(identifies: true, detects: true, prevents: prevents, rules: lines, dropSIDs: drop))
    }

    private func outgoing(port: UInt16 = 80, datagram: Bool = false) -> FlowInspection.Endpoints {
        FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "93.184.215.14", remotePort: port,
                                 datagram: datagram, servicePort: port)
    }


    @Test("Everything is off by default, and each switch needs the one before it")
    func defaults() {
        let off = InspectionSettings()
        #expect(!off.identifies && !off.detectsInForce && !off.preventsInForce)
        #expect(!InspectionSettings(identifies: false, detects: true, prevents: true, dropSIDs: [1]).detectsInForce)
        #expect(!InspectionSettings(identifies: true, detects: false, prevents: true, dropSIDs: [1]).preventsInForce)
        #expect(!InspectionSettings(identifies: true, detects: true, prevents: true).preventsInForce)
        #expect(InspectionSettings(identifies: true, detects: true, prevents: true, dropSIDs: [1]).preventsInForce)
        #expect(AppSettings().inspectionEnabled == false && AppSettings().intrusionPrevention == false)
        #expect(RuleEngine.Configuration().inspection == InspectionSettings())
    }

    @Test("What crosses to the filter is bounded in rule count, line length and bytes, even when decoded")
    func bounds() throws {
        let many = (0 ..< (InspectionSettings.maximumRules + 50)).map { "alert tcp any any -> any any (sid:\($0);)" }
        #expect(InspectionSettings(rules: many).rules.count == InspectionSettings.maximumRules)
        let long = String(repeating: "a", count: InspectionSettings.maximumRuleLength + 1)
        #expect(InspectionSettings(rules: [long, "x"]).rules == ["x"])
        #expect(InspectionSettings(rules: ["a\nb"]).rules.isEmpty)
        let big = (0 ..< 1000).map { _ in String(repeating: "b", count: 1000) }
        #expect(InspectionSettings(rules: big).rules.reduce(0) { $0 + $1.utf8.count } <= InspectionSettings.maximumRuleBytes)

        struct Raw: Encodable { var identifies = true; var detects = true; var rules: [String] }
        let data = try JSONEncoder().encode(Raw(rules: many))
        let decoded = try JSONDecoder().decode(InspectionSettings.self, from: data)
        #expect(decoded.rules.count == InspectionSettings.maximumRules && decoded.identifies && !decoded.prevents)
    }

    @Test("A configuration saved before inspection existed decodes with inspection off")
    func tolerantConfiguration() throws {
        var config = RuleEngine.Configuration()
        config.inspection = InspectionSettings(identifies: true, detects: true, rules: ["alert tcp any any -> any 80 (sid:5;)"])
        let data = try JSONEncoder().encode(config)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).inspection == config.inspection)
        var object = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        object["inspection"] = nil
        let old = try JSONSerialization.data(withJSONObject: object)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: old).inspection == InspectionSettings())
    }

    @Test("A connection recorded before inspection existed decodes without a protocol")
    func tolerantConnection() throws {
        let connection = Connection(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .appleSystem), id: "curl"),
                                    endpoint: Endpoint(host: "example.com", ip: "93.184.215.14", port: 80, transport: .tcp),
                                    verdict: Verdict(action: .allow, source: .incomingDefault, reason: "x"))
        let data = try JSONEncoder().encode(connection)
        #expect(try JSONDecoder().decode(Connection.self, from: data).identifiedProtocol == nil)
        var named = connection
        named.identifiedProtocol = IdentifiedProtocol(kind: .http, detail: "GET")
        #expect(try JSONDecoder().decode(Connection.self, from: JSONEncoder().encode(named)).identifiedProtocol?.kind == .http)
    }


    @Test("The bundled curl rule matches a cleartext curl request to port 80, not a browser")
    func idsMatchesCurl() {
        let hits = engine().scan(Self.curlRequest, transport: "tcp", source: ("192.168.1.20", 50_000), destination: ("93.184.215.14", 80), outbound: true)
        #expect(hits.map(\.sid) == [Self.curlSID])
        #expect(hits.first?.message == "curl over unencrypted HTTP" && hits.first?.severity == .info && hits.first?.drops == false)
        let browser = ascii("GET / HTTP/1.1\r\nUser-Agent: Mozilla/5.0\r\n\r\n")
        #expect(engine().scan(browser, transport: "tcp", source: ("192.168.1.20", 50_000), destination: ("93.184.215.14", 80), outbound: true).isEmpty)
    }

    @Test("Detection off, or no rules, finds nothing; a pass rule ends the scan")
    func idsOffAndPass() {
        let off = InspectionEngine(InspectionSettings(identifies: true, detects: false, rules: PacketRuleCatalog.all.map(\.line)))
        #expect(off.scan(Self.curlRequest, transport: "tcp", source: ("10.0.0.2", 1), destination: ("1.1.1.1", 80), outbound: true).isEmpty)
        let pass = engine(rules: ["pass tcp any any -> any 80 (content:\"curl\"; sid:1;)"] + PacketRuleCatalog.all.map(\.line))
        #expect(pass.scan(Self.curlRequest, transport: "tcp", source: ("10.0.0.2", 1), destination: ("1.1.1.1", 80), outbound: true).isEmpty)
    }

    @Test("Rule priority sets the finding severity")
    func severity() {
        #expect(InspectionHit(sid: 1, message: "", priority: 1, outbound: true, drops: false).severity == .critical)
        #expect(InspectionHit(sid: 1, message: "", priority: 2, outbound: true, drops: false).severity == .warning)
        #expect(InspectionHit(sid: 1, message: "", priority: 3, outbound: true, drops: false).severity == .info)
    }

    @Test("ICMP rules are left out of live inspection, and at most eight hits are kept")
    func ruleSelection() {
        let rules = (1 ... 12).map { "alert tcp any any -> any any (content:\"GET\"; sid:\($0);)" } + ["alert icmp any any -> any any (sid:99;)"]
        let e = engine(rules: rules)
        #expect(e.ruleCount == 12)
        #expect(e.scan(Self.curlRequest, transport: "tcp", source: ("10.0.0.2", 1), destination: ("1.1.1.1", 80), outbound: true).count
            == InspectionReport.maximumHits)
    }


    @Test("A cleartext request is named and matched, then both directions pass and the flow is finished")
    func flowReportsWithoutDropping() {
        var flow = FlowInspection(outgoing())
        let e = engine()
        #expect(flow.consume(Self.curlRequest, at: 0, outbound: true, engine: e) == .pass)
        #expect(flow.identified == IdentifiedProtocol(kind: .http, detail: "GET"))
        #expect(flow.hits.map(\.sid) == [Self.curlSID] && flow.dropped == nil && !flow.isFinished)
        #expect(flow.consume(ascii("HTTP/1.1 200 OK\r\n\r\n"), at: 0, outbound: false, engine: e) == .pass)
        #expect(flow.isFinished)
        #expect(flow.consume(ascii("more"), at: 100, outbound: true, engine: e) == .pass)
        let report = flow.report(connectionID: "id", host: "example.com")
        #expect(report.port == 80 && report.hits.count == 1 && report.mismatch == nil)
    }

    @Test("With prevention on, a rule chosen to drop drops the flow; others only report")
    func ipsDrops() {
        var flow = FlowInspection(outgoing())
        let e = engine(drop: [Self.curlSID], prevents: true)
        guard case .drop(let hit) = flow.consume(Self.curlRequest, at: 0, outbound: true, engine: e) else { Issue.record("not dropped"); return }
        #expect(hit.sid == Self.curlSID && flow.dropped?.sid == Self.curlSID)
        #expect(InspectionReport.dropReason(hit) == "Dropped by IPS: curl over unencrypted HTTP (sid 1000020)")

        var notChosen = FlowInspection(outgoing())
        #expect(notChosen.consume(Self.curlRequest, at: 0, outbound: true, engine: engine(prevents: true)) == .pass)
        var preventionOff = FlowInspection(outgoing())
        #expect(preventionOff.consume(Self.curlRequest, at: 0, outbound: true, engine: engine(drop: [Self.curlSID])) == .pass)
        var monitoring = FlowInspection(outgoing())
        #expect(monitoring.consume(Self.curlRequest, at: 0, outbound: true, engine: e, mayDrop: false) == .pass)
        #expect(monitoring.dropped == nil && monitoring.hits.count == 1)
    }

    @Test("An application exempt from prevention keeps its connection; the match is still reported")
    func exemptAppIsNotDropped() {
        var flow = FlowInspection(outgoing(), exemptsPrevention: true)
        #expect(flow.consume(Self.curlRequest, at: 0, outbound: true, engine: engine(drop: [Self.curlSID], prevents: true)) == .pass)
        #expect(flow.dropped == nil && flow.hits.map(\.sid) == [Self.curlSID])
    }

    @Test("Only the application named, with its developer's valid signature, is exempt")
    func exemptionNeedsTheSignature() throws {
        let steam = AppIdentity(name: "Steam Helper", bundleID: "com.valvesoftware.steam.helper", path: "/Applications/Steam.app/Contents/MacOS/steam_osx",
                                signing: .developer("Valve Corporation", team: "VALVE12345"))
        let impostor = AppIdentity(name: "Steam Helper", bundleID: "com.valvesoftware.steam.helper", path: "/tmp/steam_osx",
                                   signing: .developer("Someone", team: "ABCDE12345"))
        let settings = InspectionSettings(identifies: true, detects: true, prevents: true, dropSIDs: [1], exemptApps: [steam.ref()])
        #expect(settings.exemptsFromPrevention(steam))
        #expect(!settings.exemptsFromPrevention(impostor))
        let decoded = try JSONDecoder().decode(InspectionSettings.self, from: JSONEncoder().encode(settings))
        #expect(decoded.exemptApps == [steam.ref()])
    }

    @Test("Identification alone never drops: SSH on 443 is a mismatch that passes")
    func mismatchNeverDrops() {
        var flow = FlowInspection(outgoing(port: 443))
        let e = InspectionEngine(InspectionSettings(identifies: true, detects: true, prevents: true, rules: [], dropSIDs: [1]))
        #expect(flow.consume(ascii("SSH-2.0-OpenSSH_9.6\r\n"), at: 0, outbound: true, engine: e) == .pass)
        #expect(flow.mismatch == "SSH on port 443, which is for TLS" && flow.dropped == nil)
    }

    @Test("TLS on 443 is not a mismatch; an unfinished record is read once more, then judged")
    func tlsPeekOnce() {
        let hello = TlsFingerprintTests.hello13
        var flow = FlowInspection(outgoing(port: 443))
        let e = engine()
        #expect(flow.consume(Array(hello.prefix(5)), at: 0, outbound: true, engine: e) == .peek(hello.count))
        #expect(flow.consume(Array(hello[5...]), at: 5, outbound: true, engine: e) == .pass)
        #expect(flow.identified?.serverName == "c2.adversary.org" && flow.mismatch == nil)

        var again = FlowInspection(outgoing(port: 443))
        #expect(again.consume(Array(hello.prefix(5)), at: 0, outbound: true, engine: e) == .peek(hello.count))
        #expect(again.consume(Array(hello[5 ..< 20]), at: 5, outbound: true, engine: e) == .pass)
        #expect(again.identified?.kind == .tls)
    }

    @Test("A ClientHello longer than the usual limit is read whole only when the server name is wanted")
    func outboundLimitForNames() {
        let long: [UInt8] = [0x16, 0x03, 0x01, 0x10, 0x00]
        var plain = FlowInspection(outgoing(port: 443))
        #expect(plain.consume(long, at: 0, outbound: true, engine: engine()) == .pass)
        var naming = FlowInspection(outgoing(port: 443), outboundLimit: 5 + ProtocolIdentifier.maximumRecord)
        #expect(naming.consume(long, at: 0, outbound: true, engine: engine()) == .peek(5 + 0x1000))
    }

    @Test("Port 443 with data that is not TLS is a mismatch from the outbound side only")
    func nonTLSOn443() {
        var flow = FlowInspection(outgoing(port: 443))
        #expect(flow.consume(ascii("hello"), at: 0, outbound: false, engine: engine()) == .pass)
        #expect(flow.mismatch == nil)
        #expect(flow.consume(ascii("hello"), at: 0, outbound: true, engine: engine()) == .pass)
        #expect(flow.mismatch == "Port 443 carries something that is not TLS")
    }

    @Test("A UDP flow is judged on its first datagram, QUIC on 443 fits")
    func datagrams() {
        var flow = FlowInspection(outgoing(port: 443, datagram: true))
        let initial: [UInt8] = [0xC3, 0x00, 0x00, 0x00, 0x01, 0x08] + Array(repeating: 0xAB, count: 8) + [0x00, 0x00, 0x41, 0x00]
        #expect(flow.consume(initial, at: 0, outbound: true, engine: engine()) == .pass)
        #expect(flow.identified?.kind == .quic && flow.mismatch == nil)
    }

    @Test("Revision moves only when there is something new to report")
    func revisions() {
        var flow = FlowInspection(outgoing())
        let e = engine()
        _ = flow.consume(Self.curlRequest, at: 0, outbound: true, engine: e)
        let after = flow.revision
        #expect(after > 0)
        _ = flow.consume(ascii("HTTP/1.1 200 OK\r\n\r\n"), at: 0, outbound: false, engine: e)
        #expect(flow.revision == after)
    }

    @Test("Chunks with gaps, odd offsets and random bytes never crash and stay bounded")
    func fuzz() {
        var generator = SystemRandomNumberGenerator()
        let e = engine(rules: PacketRuleCatalog.all.map(\.line), drop: Set(PacketRuleCatalog.all.map(\.sid)), prevents: true)
        for _ in 0 ..< 500 {
            var flow = FlowInspection(outgoing(port: [80, 443, 22, 53, 3389].randomElement(using: &generator)!,
                                               datagram: Bool.random(using: &generator)))
            for _ in 0 ..< 6 {
                let count = Int.random(in: 0 ... 3000, using: &generator)
                let chunk = (0 ..< count).map { _ in UInt8.random(in: 0 ... 255, using: &generator) }
                let offset = Int.random(in: -5 ... 4000, using: &generator)
                let step = flow.consume(chunk, at: offset, outbound: Bool.random(using: &generator), engine: e)
                if case .peek(let n) = step { #expect(n <= ProtocolIdentifier.maximumBytes) }
            }
            #expect(flow.hits.count <= InspectionReport.maximumHits)
        }
    }

    @Test("The byte pair prefilter never changes what matches")
    func prefilterIsExact() {
        var generator = SystemRandomNumberGenerator()
        let set = PacketRuleSet(text: PacketRuleCatalog.all.map(\.line).joined(separator: "\n") + "\n"
            + "alert tcp any any -> any any (content:\"ab\"; nocase; content:!\"zz\"; sid:7;)\n"
            + "alert tcp any any -> any any (content:\"|00 01|\"; content:\"Q\"; distance:0; within:3; sid:8;)")
        let alphabet = Array("abzQ \u{0}\u{1}curl/Agent:-PRIVATE KEY".utf8)
        for _ in 0 ..< 2000 {
            let count = Int.random(in: 0 ... 80, using: &generator)
            var payload = (0 ..< count).map { _ in alphabet.randomElement(using: &generator)! }
            if Bool.random(using: &generator) { payload = Self.curlRequest + payload }
            for rule in set.rules {
                let plain = PacketRule.Subject(transport: "tcp", srcIP: "10.0.0.2", dstIP: "93.184.215.14", srcPort: 1, dstPort: 80, payload: payload)
                let filtered = PacketRule.Subject(transport: "tcp", srcIP: "10.0.0.2", dstIP: "93.184.215.14", srcPort: 1, dstPort: 80,
                                                  payload: payload, prefilter: true)
                #expect(rule.matches(plain) == rule.matches(filtered))
            }
        }
    }


    @Test("Matching cost per flow stays small with the bundled rules and with 2000 rules")
    func matchingCost() {
        let bundled = engine(rules: PacketRuleCatalog.all.map(\.line))
        let manyLines = (0 ..< InspectionSettings.maximumRules).map { i -> String in
            switch i % 4 {
            case 0: return "alert tcp any any -> $EXTERNAL_NET \(1000 + i) (msg:\"port \(i)\"; sid:\(2_000_000 + i);)"
            case 1: return "alert tcp any any -> any 80 (msg:\"token \(i)\"; content:\"X-Token-\(i)|3a|\"; nocase; sid:\(2_000_000 + i);)"
            case 2: return "alert tcp $HOME_NET any -> any any (msg:\"path \(i)\"; content:\"GET \"; depth:4; content:\"/p\(i)/\"; distance:0; sid:\(2_000_000 + i);)"
            default: return "alert udp any any -> any 53 (msg:\"dns \(i)\"; content:\"|00 01 00 00|\"; sid:\(2_000_000 + i);)"
            }
        }
        let many = engine(rules: manyLines)
        #expect(many.ruleCount == InspectionSettings.maximumRules)
        let tls = TlsFingerprintTests.hello13
        let payload = Array(Self.curlRequest + Array(repeating: UInt8(0x61), count: 2048 - Self.curlRequest.count))
        func perFlow(_ e: InspectionEngine, _ bytes: [UInt8], port: UInt16, rounds: Int) -> Double {
            let clock = ContinuousClock()
            let elapsed = clock.measure {
                for _ in 0 ..< rounds {
                    var flow = FlowInspection(outgoing(port: port))
                    _ = flow.consume(bytes, at: 0, outbound: true, engine: e)
                    _ = flow.consume(bytes, at: 0, outbound: false, engine: e)
                }
            }
            return Double(elapsed.components.attoseconds) / 1e12 / Double(rounds) + Double(elapsed.components.seconds) * 1e6 / Double(rounds)
        }
        let results = [
            ("bundled rules, 2 KB HTTP each way", perFlow(bundled, payload, port: 80, rounds: 200)),
            ("bundled rules, TLS ClientHello", perFlow(bundled, tls, port: 443, rounds: 200)),
            ("2000 rules, 2 KB HTTP each way", perFlow(many, payload, port: 80, rounds: 20)),
            ("2000 rules, TLS ClientHello", perFlow(many, tls, port: 443, rounds: 20)),
        ]
        for (label, micros) in results {
            print("inspection cost per flow, \(label): \(String(format: "%.1f", micros)) µs")
        }
        #expect(results.allSatisfy { $0.1 < 50_000 })
    }

    @Test("A first fragment shorter than a record header is followed by more reads while the name is wanted")
    func nameSurvivesTinyFragments() {
        let hello = TlsFingerprintTests.hello13
        var flow = FlowInspection(outgoing(port: 443), outboundLimit: 5 + ProtocolIdentifier.maximumRecord)
        let e = engine()
        #expect(flow.consume(Array(hello.prefix(2)), at: 0, outbound: true, engine: e) == .peek(5))
        #expect(flow.consume(Array(hello[2 ..< 5]), at: 2, outbound: true, engine: e) == .peek(hello.count))
        #expect(flow.consume(Array(hello[5...]), at: 5, outbound: true, engine: e) == .pass)
        #expect(flow.identified?.serverName == "c2.adversary.org" && flow.mismatch == nil)
        var plain = FlowInspection(outgoing(port: 443))
        #expect(plain.consume(Array(hello.prefix(2)), at: 0, outbound: true, engine: e) == .peek(5))
        #expect(plain.consume(Array(hello[2 ..< 5]), at: 2, outbound: true, engine: e) == .pass)
        #expect(plain.mismatch == nil)
    }

    @Test("A finished side keeps no bytes, and a limit on decoded settings cuts hostile lists")
    func boundedDecoding() throws {
        let junk = (0 ..< 5000).map { "alert tcp any any -> any any (sid:\($0);)" }
        let sids = Array(0 ..< 5000)
        struct Raw: Encodable { var rules: [String]; var dropSIDs: [Int] }
        let data = try JSONEncoder().encode(Raw(rules: junk, dropSIDs: sids))
        let decoded = try JSONDecoder().decode(InspectionSettings.self, from: data)
        #expect(decoded.rules.count == InspectionSettings.maximumRules && decoded.dropSIDs.count == InspectionSettings.maximumDropRules)
        #expect(ConfigurationUpdate.maximumBytes > 0)
    }

    @Test("An imported rule numbered like a ready rule is not run live")
    func reservedSIDs() {
        #expect(PacketRuleCatalog.all.allSatisfy { PacketRuleCatalog.reservedSIDs.contains($0.sid) })
    }


    private func hits(_ rule: String, sends text: String, outbound: Bool, incoming: Bool = false, datagram: Bool = false) -> [Int] {
        var endpoints = outgoing(port: 80, datagram: datagram)
        endpoints.incoming = incoming
        var flow = FlowInspection(endpoints)
        _ = flow.consume(ascii(text), at: 0, outbound: outbound, engine: engine(rules: [rule]), mayDrop: false)
        return flow.hits.map(\.sid)
    }

    private static let toServer = #"alert tcp any any -> any any (msg:"s"; flow:established,to_server; content:"PING"; sid:7;)"#
    private static let toClient = #"alert tcp any any -> any any (msg:"c"; flow:established,to_client; content:"PING"; sid:8;)"#
    private static let anyWay = #"alert tcp any any -> any any (msg:"a"; flow:established; content:"PING"; sid:9;)"#

    @Test("The client's bytes are to_server, the server's to_client, for a flow this Mac opened")
    func directionOutgoing() {
        #expect(hits(Self.toServer, sends: "PING", outbound: true) == [7])
        #expect(hits(Self.toServer, sends: "PING", outbound: false).isEmpty)
        #expect(hits(Self.toClient, sends: "PING", outbound: false) == [8])
        #expect(hits(Self.toClient, sends: "PING", outbound: true).isEmpty)
    }

    @Test("For a flow the peer opened, the peer's bytes are the client's")
    func directionIncoming() {
        #expect(hits(Self.toServer, sends: "PING", outbound: false, incoming: true) == [7])
        #expect(hits(Self.toServer, sends: "PING", outbound: true, incoming: true).isEmpty)
        #expect(hits(Self.toClient, sends: "PING", outbound: true, incoming: true) == [8])
    }

    @Test("A rule with no direction, or only established, matches both ways")
    func directionAbsent() {
        #expect(hits(Self.anyWay, sends: "PING", outbound: true) == [9])
        #expect(hits(Self.anyWay, sends: "PING", outbound: false) == [9])
    }

    @Test("from_client and from_server are to_server and to_client, and two directions never match")
    func directionSynonyms() {
        let set = PacketRuleSet(text: #"alert tcp any any -> any any (flow:from_client; content:"A"; sid:1;)"# + "\n"
            + #"alert tcp any any -> any any (flow:from_server; content:"A"; sid:2;)"# + "\n"
            + #"alert tcp any any -> any any (flow:to_server,to_client; content:"A"; sid:3;)"#)
        #expect(set.rules.map(\.sid) == [1, 2] && set.skipped.count == 1)
        #expect(set.rules[0].flowDirection == .toServer && set.rules[1].flowDirection == .toClient)
        #expect(set.rules.allSatisfy { !$0.ignoresFlow && $0.checksFlowPartlyInCaptures })
    }

    private static let established = #"alert udp any any -> any any (flow:established; content:"PING"; sid:10;)"#
    private static let notEstablished = #"alert udp any any -> any any (flow:not_established; content:"PING"; sid:11;)"#
    private static let stateless = #"alert udp any any -> any any (flow:stateless; content:"PING"; sid:12;)"#

    @Test("A live TCP flow is established: the filter sees it only once it is connected")
    func stateTCP() {
        #expect(hits(Self.established.replacingOccurrences(of: "udp", with: "tcp"), sends: "PING", outbound: true) == [10])
        #expect(hits(Self.notEstablished.replacingOccurrences(of: "udp", with: "tcp"), sends: "PING", outbound: true).isEmpty)
        #expect(hits(Self.notEstablished.replacingOccurrences(of: "udp", with: "tcp"), sends: "PING", outbound: false, incoming: true).isEmpty)
    }

    @Test("A UDP flow is established once datagrams went both ways")
    func stateUDP() {
        let rules = [Self.established, Self.notEstablished, Self.stateless]
        var flow = FlowInspection(outgoing(port: 80, datagram: true))
        _ = flow.consume(ascii("PING"), at: 0, outbound: true, engine: engine(rules: rules), mayDrop: false)
        #expect(flow.hits.map(\.sid) == [11, 12])
        _ = flow.consume(ascii("PING"), at: 0, outbound: false, engine: engine(rules: rules), mayDrop: false)
        #expect(flow.hits.map(\.sid) == [11, 12, 10])
        #expect(FlowInspection.state(datagram: true, otherSideSeen: false) == .notEstablished)
        #expect(FlowInspection.state(datagram: false, otherSideSeen: false) == .established)
    }

    @Test("A capture packet has no state; other flow keywords are left out and said so; two states are refused")
    func stateInCaptures() {
        let set = PacketRuleSet(text: Self.notEstablished + "\n" + #"alert udp any any -> any any (flow:only_stream; content:"PING"; sid:13;)"#
            + "\n" + #"alert udp any any -> any any (flow:established,not_established; sid:14;)"#)
        #expect(set.rules.map(\.sid) == [11, 13] && set.rules.map(\.ignoresFlow) == [false, true])
        #expect(set.skipped.map(\.reason) == ["flow names both established and not_established"])
        let subject = PacketRule.Subject(transport: "udp", srcIP: "1.1.1.1", dstIP: "2.2.2.2", srcPort: 5, dstPort: 53, payload: ascii("PING"))
        #expect(set.rules[0].matches(subject))
        let later = PacketRule.Subject(transport: "udp", srcIP: "1.1.1.1", dstIP: "2.2.2.2", srcPort: 5, dstPort: 53, payload: ascii("PING"),
                                       flowState: .established)
        #expect(!set.rules[0].matches(later))
    }

    @Test("A capture packet has no direction, so a rule with a direction still matches it")
    func captureIgnoresDirection() {
        let set = PacketRuleSet(text: Self.toServer)
        let subject = PacketRule.Subject(transport: "tcp", srcIP: "1.1.1.1", dstIP: "2.2.2.2", srcPort: 80, dstPort: 5, payload: ascii("PING"))
        #expect(set.rules[0].matches(subject))
        let wrong = PacketRule.Subject(transport: "tcp", srcIP: "1.1.1.1", dstIP: "2.2.2.2", srcPort: 80, dstPort: 5, payload: ascii("PING"),
                                       flowDirection: .toClient)
        #expect(!set.rules[0].matches(wrong))
    }

    @Test("The direction helper")
    func directionHelper() {
        #expect(FlowInspection.direction(outbound: true, incoming: false) == .toServer)
        #expect(FlowInspection.direction(outbound: false, incoming: false) == .toClient)
        #expect(FlowInspection.direction(outbound: false, incoming: true) == .toServer)
        #expect(FlowInspection.direction(outbound: true, incoming: true) == .toClient)
    }


    private static let udpRule = #"drop udp any any -> any 5353 (msg:"u"; flow:to_server; content:"EVIL"; sid:11;)"#

    @Test("The first datagram of a flow decided at its first data is inspected, and a drop rule drops it")
    func firstDatagramDrops() {
        var flow = FlowInspection(outgoing(port: 5353, datagram: true))
        let e = engine(rules: [Self.udpRule], drop: [11], prevents: true)
        guard case .drop(let hit) = flow.consume(ascii("xxEVILxx"), at: 0, outbound: true, engine: e) else {
            Issue.record("expected a drop"); return
        }
        #expect(hit.sid == 11 && flow.dropped?.sid == 11)
    }

    @Test("The same datagram is only reported in monitoring mode, or when prevention is off, or inspection is off")
    func firstDatagramNotDropped() {
        var monitored = FlowInspection(outgoing(port: 5353, datagram: true))
        #expect(monitored.consume(ascii("EVIL"), at: 0, outbound: true, engine: engine(rules: [Self.udpRule], drop: [11], prevents: true),
                                  mayDrop: false) == .pass)
        #expect(monitored.hits.map(\.sid) == [11] && monitored.dropped == nil)
        var detectOnly = FlowInspection(outgoing(port: 5353, datagram: true))
        #expect(detectOnly.consume(ascii("EVIL"), at: 0, outbound: true, engine: engine(rules: [Self.udpRule], drop: [11])) == .pass)
        var off = FlowInspection(outgoing(port: 5353, datagram: true))
        let disabled = InspectionEngine(InspectionSettings(identifies: false, detects: true, prevents: true, rules: [Self.udpRule], dropSIDs: [11]))
        #expect(off.consume(ascii("EVIL"), at: 0, outbound: true, engine: disabled) == .pass && off.hits.isEmpty)
    }

    @Test("A reply datagram is to_client and is not matched by a to_server rule; the bytes kept stay bounded")
    func firstDatagramReplyAndBound() {
        var flow = FlowInspection(outgoing(port: 5353, datagram: true))
        let e = engine(rules: [Self.udpRule])
        #expect(flow.consume(ascii("EVIL"), at: 0, outbound: false, engine: e) == .pass)
        #expect(flow.hits.isEmpty)
        var big = FlowInspection(outgoing(port: 5353, datagram: true))
        _ = big.consume(Array(repeating: 0x41, count: 100_000), at: 0, outbound: true, engine: e)
        #expect(big.isFinished == false && big.hits.isEmpty)
    }


    private func blocking(_ on: Bool = true) -> InspectionEngine {
        InspectionEngine(InspectionSettings(identifies: true, blocksMismatch: on))
    }
    private static let tlsHello: [UInt8] = [0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00]

    @Test("Blocking a mismatch is off by default and needs identification")
    func mismatchDefaults() {
        #expect(!InspectionSettings().blocksMismatchInForce)
        #expect(!InspectionSettings(identifies: false, blocksMismatch: true).blocksMismatchInForce)
        #expect(InspectionSettings(identifies: true, blocksMismatch: true).blocksMismatchInForce)
    }

    @Test("HTTP on port 443 ends the flow only when blocking is on, and the reason is recorded")
    func mismatchDrops() {
        var reported = FlowInspection(outgoing(port: 443))
        #expect(reported.consume(Self.curlRequest, at: 0, outbound: true, engine: blocking(false)) == .pass)
        #expect(reported.mismatch != nil && !reported.droppedForMismatch)
        var flow = FlowInspection(outgoing(port: 443))
        guard case .dropMismatch(let why) = flow.consume(Self.curlRequest, at: 0, outbound: true, engine: blocking()) else {
            Issue.record("not dropped"); return
        }
        #expect(why.contains("HTTP") && flow.droppedForMismatch)
        let report = flow.report(connectionID: "id", host: "example.com")
        #expect(report.droppedForMismatch == true && report.mismatch == why)
    }

    @Test("TLS on 443, QUIC on UDP 443 and ports with no expectation pass with blocking on")
    func matchingPasses() {
        var tls = FlowInspection(outgoing(port: 443))
        #expect(tls.consume(Self.tlsHello, at: 0, outbound: true, engine: blocking()) == .pass)
        #expect(tls.mismatch == nil)
        var other = FlowInspection(outgoing(port: 9_000))
        #expect(other.consume(Self.curlRequest, at: 0, outbound: true, engine: blocking()) == .pass)
        #expect(other.mismatch == nil)
    }

    @Test("When nothing may be dropped (monitoring, pause) the mismatch is only reported")
    func mismatchNotDroppedWhenMonitoring() {
        var flow = FlowInspection(outgoing(port: 443))
        #expect(flow.consume(Self.curlRequest, at: 0, outbound: true, engine: blocking(), mayDrop: false) == .pass)
        #expect(flow.mismatch != nil && !flow.droppedForMismatch)
    }

    @Test("Unrecognised data on 443 from Apple's own software is not ended, an identified mismatch still is")
    func appleUnrecognised() {
        let noise: [UInt8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]
        var apple = FlowInspection(outgoing(port: 443), exemptsUnrecognised: true)
        #expect(apple.consume(noise, at: 0, outbound: true, engine: blocking()) == .pass)
        var other = FlowInspection(outgoing(port: 443))
        if case .dropMismatch = other.consume(noise, at: 0, outbound: true, engine: blocking()) {} else { Issue.record("not dropped") }
        var appleHTTP = FlowInspection(outgoing(port: 443), exemptsUnrecognised: true)
        if case .dropMismatch = appleHTTP.consume(Self.curlRequest, at: 0, outbound: true, engine: blocking()) {} else { Issue.record("HTTP on 443 not dropped") }
    }

    @Test("The expected protocol per port is a pure table")
    func expectedTable() {
        #expect(ProtocolIdentifier.expected(port: 443, datagram: false) == [.tls])
        #expect(ProtocolIdentifier.expected(port: 443, datagram: true) == [.quic])
        #expect(ProtocolIdentifier.expected(port: 53, datagram: false) == [.dnsOverTCP])
        #expect(ProtocolIdentifier.expected(port: 80, datagram: false) == [.http, .http2])
        #expect(ProtocolIdentifier.expected(port: 22, datagram: false) == [.ssh])
        #expect(ProtocolIdentifier.expected(port: 51_820, datagram: true) == nil)
    }
}
