import Foundation
import Testing
@testable import ENGFCore

@Suite("Weak negotiated TLS")
struct WeakTlsTests {
    static func serverHello(version: UInt16 = 0x0303, suite: UInt16 = 0xC02F, selected: UInt16? = nil,
                            withoutExtensions: Bool = false, sessionID: Int = 32, after: [UInt8] = []) -> [UInt8] {
        func u16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }
        var body = u16(version) + Array(repeating: 0xBB, count: 32) + [UInt8(sessionID)] + Array(repeating: 0xCC, count: sessionID)
        body += u16(suite) + [0x00]
        if !withoutExtensions {
            let extensions: [UInt8] = selected.map { [0x00, 0x2B, 0x00, 0x02] + u16($0) } ?? []
            body += u16(UInt16(extensions.count)) + extensions
        }
        let handshake: [UInt8] = [0x02, 0x00] + u16(UInt16(body.count)) + body
        let record = handshake + after
        return [0x16, 0x03, 0x03] + u16(UInt16(record.count)) + record
    }

    static func hex(_ string: String) -> [UInt8] {
        stride(from: 0, to: string.count, by: 2).map { offset in
            let start = string.index(string.startIndex, offsetBy: offset)
            return UInt8(string[start ..< string.index(start, offsetBy: 2)], radix: 16) ?? 0
        }
    }

    private func outgoing(port: UInt16 = 443) -> FlowInspection.Endpoints {
        FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "93.184.215.14", remotePort: port,
                                 datagram: false, servicePort: port)
    }

    private func engine(blocks: Bool = false) -> InspectionEngine {
        InspectionEngine(InspectionSettings(identifies: true, blocksWeakTls: blocks))
    }


    @Test("The version comes from supported_versions when present, else from the legacy field; the suite is read")
    func parsesVersionAndSuite() {
        #expect(TlsServerHello.parse(Self.serverHello(selected: 0x0304, after: [])) == TlsServerHello(version: 0x0304, cipherSuite: 0xC02F))
        #expect(TlsServerHello.parse(Self.serverHello(version: 0x0301, suite: 0x0005)) == TlsServerHello(version: 0x0301, cipherSuite: 0x0005))
        #expect(TlsServerHello.parse(Self.serverHello(version: 0x0300, suite: 0x0004, withoutExtensions: true))
            == TlsServerHello(version: 0x0300, cipherSuite: 0x0004), "an SSL 3.0 server often sends no extensions")
        #expect(TlsServerHello.parse(TlsFingerprintTests.serverHello13)?.version == 0x0304)
        #expect(TlsServerHello.parse(TlsFingerprintTests.serverHello12) == TlsServerHello(version: 0x0303, cipherSuite: 0xC02F))
    }

    @Test("A record cut short after a whole ServerHello still reads, as when the certificate follows in the same record")
    func truncatedRecordAfterHello() {
        let full = Self.serverHello(version: 0x0301, suite: 0x0005, after: Array(repeating: 0x0B, count: 6000))
        let read = Array(full.prefix(ProtocolIdentifier.maximumBytes))
        #expect(TlsServerHello.parse(read) == TlsServerHello(version: 0x0301, cipherSuite: 0x0005))
    }

    @Test("Not a ServerHello, or one cut short, is nil")
    func refusesOtherInput() {
        #expect(TlsServerHello.parse(TlsFingerprintTests.hello12) == nil, "a ClientHello is not a ServerHello")
        #expect(TlsServerHello.parse(Array("HTTP/1.1 200 OK\r\n".utf8)) == nil)
        #expect(TlsServerHello.parse([UInt8]()) == nil)
        #expect(TlsServerHello.parse(Self.serverHello(sessionID: 33)) == nil, "a session id is at most 32 bytes")
        let listed = Self.hex("16030300330200002f0303bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
            + "bbbbbbbbbbbbbbbbbbbbbb001303000007002b0003020304")
        #expect(TlsServerHello.parse(listed) == nil)
    }

    @Test("Every prefix and every single-byte change of a ServerHello returns without trapping")
    func truncationAndMutation() {
        let after: [UInt8] = [0x0B, 0x00, 0x00, 0x10]
        let seeds = [(Self.serverHello(selected: 0x0304), 0), (Self.serverHello(version: 0x0301, suite: 0x0005, withoutExtensions: true), 0),
                     (Self.serverHello(after: after), after.count)]
        for (seed, trailing) in seeds {
            for end in 0 ..< seed.count {
                let parsed = TlsServerHello.parse(Array(seed.prefix(end)))
                #expect((parsed != nil) == (end >= seed.count - trailing), "prefix \(end) of \(seed.count)")
                _ = TlsServerHello.parse(seed[end...])
            }
            for index in seed.indices {
                for value: UInt8 in [0x00, 0x01, 0x7F, 0x80, 0xFF] {
                    var mutant = seed
                    mutant[index] = value
                    _ = TlsServerHello.parse(mutant)
                }
            }
        }
        let huge: [UInt8] = [0x16, 0x03, 0x03, 0xFF, 0xFF, 0x02, 0xFF, 0xFF, 0xFF, 0x03, 0x03]
        #expect(TlsServerHello.parse(huge) == nil)
        #expect(TlsServerHello.parse(Array(Self.serverHello(selected: 0x0304).dropLast(1))) == nil)
    }


    @Test("Old versions and NULL, export and RC4 suites are weak; TLS 1.2 and 1.3 with a modern suite are not")
    func weakness() {
        #expect(TlsServerHello(version: 0x0304, cipherSuite: 0x1301).weakness == nil)
        #expect(TlsServerHello(version: 0x0303, cipherSuite: 0xC02F).weakness == nil)
        #expect(TlsServerHello(version: 0x0302, cipherSuite: 0xC013).weakness == "TLS 1.1")
        #expect(TlsServerHello(version: 0x0301, cipherSuite: 0x002F).weakness == "TLS 1.0")
        #expect(TlsServerHello(version: 0x0300, cipherSuite: 0x002F).weakness == "SSL 3.0")
        #expect(TlsServerHello(version: 0x0303, cipherSuite: 0x0005).weakness == "RC4 cipher suite 0x0005")
        #expect(TlsServerHello(version: 0x0303, cipherSuite: 0x003B).weakness == "NULL cipher suite 0x003B")
        #expect(TlsServerHello(version: 0x0304, cipherSuite: 0xC0B4).weakness == "NULL cipher suite 0xC0B4")
        #expect(TlsServerHello(version: 0x0301, cipherSuite: 0x0003).weakness == "TLS 1.0, Export cipher suite 0x0003")
        #expect(TlsServerHello(version: 0x0305, cipherSuite: 0x1301).weakness == nil, "a newer version is not weak")
    }


    @Test("Blocking weak TLS is off by default and needs identification; the setting decodes tolerantly")
    func settingDefaults() throws {
        #expect(!InspectionSettings().blocksWeakTlsInForce)
        #expect(!InspectionSettings(identifies: false, blocksWeakTls: true).blocksWeakTlsInForce)
        #expect(InspectionSettings(identifies: true, blocksWeakTls: true).blocksWeakTlsInForce)
        let old = try JSONDecoder().decode(InspectionSettings.self, from: Data(#"{"identifies":true}"#.utf8))
        #expect(!old.blocksWeakTls)
        let odd = try JSONDecoder().decode(InspectionSettings.self, from: Data(#"{"identifies":true,"blocksWeakTls":"yes"}"#.utf8))
        #expect(!odd.blocksWeakTls)
        let round = try JSONDecoder().decode(InspectionSettings.self,
                                             from: JSONEncoder().encode(InspectionSettings(identifies: true, blocksWeakTls: true)))
        #expect(round.blocksWeakTlsInForce)
        let app = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(!app.inspectionBlocksWeakTls)
    }

    @Test("A weak ServerHello is reported, and ends the flow only with blocking on and while dropping is allowed")
    func flowDecision() {
        let weak = Self.serverHello(version: 0x0301, suite: 0x0005)
        var reported = FlowInspection(outgoing())
        #expect(reported.consume(weak, at: 0, outbound: false, engine: engine()) == .pass)
        #expect(reported.weakTls == "TLS 1.0, RC4 cipher suite 0x0005" && !reported.droppedForWeakTls)

        var monitoring = FlowInspection(outgoing())
        #expect(monitoring.consume(weak, at: 0, outbound: false, engine: engine(blocks: true), mayDrop: false) == .pass)
        #expect(monitoring.weakTls != nil && !monitoring.droppedForWeakTls)

        var blocked = FlowInspection(outgoing())
        #expect(blocked.consume(weak, at: 0, outbound: false, engine: engine(blocks: true)) == .dropWeakTls("TLS 1.0, RC4 cipher suite 0x0005"))
        #expect(blocked.droppedForWeakTls)

        var modern = FlowInspection(outgoing())
        #expect(modern.consume(Self.serverHello(selected: 0x0304), at: 0, outbound: false, engine: engine(blocks: true)) == .pass)
        #expect(modern.weakTls == nil)
    }

    @Test("Only the server side of a TCP flow this Mac opened is judged")
    func onlyServerOfOutgoingFlow() {
        let weak = Self.serverHello(version: 0x0301, suite: 0x002F)
        var sent = FlowInspection(outgoing())
        #expect(sent.consume(weak, at: 0, outbound: true, engine: engine(blocks: true)) == .pass)
        #expect(sent.weakTls == nil, "bytes this Mac sends are not the server's")
        let incoming = FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 443, remoteIP: "192.168.1.30", remotePort: 50_000,
                                                datagram: false, servicePort: 443, incoming: true)
        var served = FlowInspection(incoming)
        #expect(served.consume(weak, at: 0, outbound: false, engine: engine(blocks: true)) == .pass)
        #expect(served.weakTls == nil)
    }

    @Test("The intrusion prevention exemption does not stop the weak TLS block")
    func exemptionDoesNotApply() {
        var flow = FlowInspection(outgoing(), exemptsPrevention: true)
        let step = flow.consume(Self.serverHello(version: 0x0302), at: 0, outbound: false, engine: engine(blocks: true))
        #expect(step == .dropWeakTls("TLS 1.1"))
    }


    @Test("The report carries what was weak and whether the flow ended; an older report decodes without them")
    func report() throws {
        var flow = FlowInspection(outgoing())
        _ = flow.consume(Self.serverHello(version: 0x0300, suite: 0x002F), at: 0, outbound: false, engine: engine(blocks: true))
        let report = flow.report(connectionID: "c1", host: "old.example")
        #expect(report.weakTls == "SSL 3.0" && report.droppedForWeakTls == true)
        let decoded = try JSONDecoder().decode(InspectionReport.self, from: JSONEncoder().encode(report))
        #expect(decoded == report)
        let older = InspectionReport(connectionID: "c2", host: "h", port: 443, at: Date(timeIntervalSince1970: 0))
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(older)) as? [String: Any])
        json["weakTls"] = nil; json["droppedForWeakTls"] = nil
        let back = try JSONDecoder().decode(InspectionReport.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.weakTls == nil && back.droppedForWeakTls == nil)
        #expect(InspectionReport.weakTlsDropReason("SSL 3.0") == "Weak TLS negotiated: SSL 3.0")
        #expect(InspectionReport.dropReasonPrefixes.contains { InspectionReport.weakTlsDropReason("x").hasPrefix($0) })
        #expect(ExplanationSource(reason: InspectionReport.weakTlsDropReason("TLS 1.0"), ruleID: nil, action: .deny) == .weakTls)
        #expect(ExplanationSource(Verdict(action: .deny, source: .weakTls, reason: "x")) == .weakTls)
    }
}
