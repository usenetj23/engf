import Foundation
import Testing
@testable import ENGFCore

private struct HelloBuilder {
    var legacyVersion: UInt16 = 0x0303
    var supportedVersions: [UInt16]? = [0x0304, 0x0303]
    var groups: [UInt16] = [0x001D, 0x0017]
    var keyShareGroups: [UInt16] = [0x001D]
    var ech = false
    var alpn = ["h2", "http/1.1"]
    var sni: String? = "example.test"
    var grease = true

    private func u16(_ v: UInt16) -> [UInt8] { [UInt8(v >> 8), UInt8(v & 0xFF)] }
    private func ext(_ type: UInt16, _ body: [UInt8]) -> [UInt8] { u16(type) + u16(UInt16(body.count)) + body }

    func bytes() -> [UInt8] {
        var extensions: [UInt8] = []
        if let sni {
            let name = Array(sni.utf8)
            let entry: [UInt8] = [0] + u16(UInt16(name.count)) + name
            extensions += ext(0, u16(UInt16(entry.count)) + entry)
        }
        let allGroups = (grease ? [0x0A0A] : []) + groups
        extensions += ext(10, u16(UInt16(allGroups.count * 2)) + allGroups.flatMap { u16($0) })
        let protocols = alpn.flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) }
        extensions += ext(16, u16(UInt16(protocols.count)) + protocols)
        if let versions = supportedVersions {
            let list = (grease ? [0x1A1A] : []) + versions
            extensions += ext(43, [UInt8(list.count * 2)] + list.flatMap { u16($0) })
        }
        let shares = keyShareGroups.flatMap { u16($0) + u16(4) + [1, 2, 3, 4] }
        extensions += ext(51, u16(UInt16(shares.count)) + shares)
        if ech { extensions += ext(0xFE0D, [0x00, 0x00, 0x01, 0x02, 0x03]) }

        var body: [UInt8] = u16(legacyVersion) + [UInt8](repeating: 0x11, count: 32)
        body += [0]
        body += u16(4) + u16(0x1301) + u16(0xC02F)
        body += [1, 0]
        body += u16(UInt16(extensions.count)) + extensions
        let handshake: [UInt8] = [0x01, UInt8(body.count >> 16), UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body
        return [0x16, 0x03, 0x01] + u16(UInt16(handshake.count)) + handshake
    }
}

@Suite("TLS posture")
struct TlsPostureTests {
    @Test("A current client: TLS 1.3, X25519MLKEM768 in the key share, ECH, no old version")
    func modern() throws {
        let hello = HelloBuilder(groups: [0x11EC, 0x001D, 0x0017], keyShareGroups: [0x11EC, 0x001D], ech: true)
        let parsed = try #require(TlsFingerprint.clientHello(hello.bytes()))
        #expect(parsed.keyShareGroups == [0x11EC, 0x001D] && parsed.offersECH)
        let posture = try #require(TlsPosture.of(hello.bytes()))
        #expect(posture == TlsPosture(offersLegacyTLS: false, offersTLS13: true, offersPostQuantum: true, offersECH: true))
    }

    @Test("A hybrid group only in supported_groups counts as offered")
    func supportedGroupsOnly() throws {
        let hello = HelloBuilder(groups: [0x001D, 0x11EC], keyShareGroups: [0x001D])
        #expect(try #require(TlsPosture.of(hello.bytes())).offersPostQuantum)
    }

    @Test("Each post-quantum codepoint counts, a classical group does not", arguments: [0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399, 0x639A])
    func codepoints(group: Int) throws {
        #expect(try #require(TlsPosture.of(HelloBuilder(groups: [UInt16(group)], keyShareGroups: []).bytes())).offersPostQuantum)
        #expect(try !#require(TlsPosture.of(HelloBuilder(groups: [0x001D, 0x0017, 0x0018, 0x0100], keyShareGroups: [0x001D]).bytes())).offersPostQuantum)
    }

    @Test("A TLS 1.2 client from before supported_versions: no 1.3, no post-quantum, no ECH")
    func tls12Only() throws {
        let hello = HelloBuilder(supportedVersions: nil, keyShareGroups: [])
        let posture = try #require(TlsPosture.of(hello.bytes()))
        #expect(posture == TlsPosture(offersLegacyTLS: false, offersTLS13: false, offersPostQuantum: false, offersECH: false))
    }

    @Test("TLS 1.0 as the legacy version, or listed in supported_versions, is an old version")
    func legacy() throws {
        let old = HelloBuilder(legacyVersion: 0x0301, supportedVersions: nil, keyShareGroups: [])
        #expect(try #require(TlsPosture.of(old.bytes())).offersLegacyTLS)
        let listed = HelloBuilder(supportedVersions: [0x0304, 0x0303, 0x0302, 0x0301])
        let posture = try #require(TlsPosture.of(listed.bytes()))
        #expect(posture.offersLegacyTLS && posture.offersTLS13)
        let ssl3 = HelloBuilder(legacyVersion: 0x0300, supportedVersions: nil, keyShareGroups: [])
        #expect(try #require(TlsPosture.of(ssl3.bytes())).offersLegacyTLS)
    }

    @Test("GREASE values do not count and a cut or damaged hello gives nothing")
    func greaseAndTruncation() throws {
        let hello = HelloBuilder(groups: [0x001D], keyShareGroups: [0x001D], grease: true).bytes()
        #expect(try #require(TlsFingerprint.clientHello(hello)).keyShareGroups == [0x001D])
        #expect(TlsPosture.of(Array(hello.dropLast(5))) == nil)
        #expect(TlsPosture.of(Array("GET / HTTP/1.1\r\n\r\n".utf8)) == nil)
    }

    @Test("A ledger counts per program and day, flags from the last 30 days, and prunes")
    func ledger() throws {
        var ledger = TlsPostureLedger()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let modern = TlsPosture(offersLegacyTLS: false, offersTLS13: true, offersPostQuantum: true, offersECH: true)
        let old = TlsPosture(offersLegacyTLS: true, offersTLS13: false, offersPostQuantum: false, offersECH: false)
        ledger.record(app: "a", modern, at: now)
        ledger.record(app: "a", modern, at: now)
        ledger.record(app: "b", old, at: now)
        ledger.record(app: "b", old, at: now.addingTimeInterval(-40 * 86_400))
        let a = try #require(ledger.summary(for: "a", now: now)), b = try #require(ledger.summary(for: "b", now: now))
        #expect(a.counts.hellos == 2 && a.usesECH && !a.offersLegacyTLS && !a.lacksTLS13 && !a.lacksPostQuantum && !a.isWeak)
        #expect(b.counts.hellos == 1 && b.offersLegacyTLS && b.lacksTLS13 && b.lacksPostQuantum && b.isWeak)
        #expect(ledger.summary(for: "c", now: now) == nil)
        #expect(ledger.takeDirty().count == 3 && !ledger.hasDirtyRows)
        ledger.prune(now: now)
        #expect(ledger.summary(for: "b", now: now.addingTimeInterval(40 * 86_400)) == nil)
        #expect(ledger.summary(for: "b", now: now)?.counts.hellos == 1)
    }

    @Test("The store keeps the counts and drops days past the retention")
    func store() async throws {
        let store = try Store(location: .memory)
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var ledger = TlsPostureLedger()
        let posture = TlsPosture(offersLegacyTLS: false, offersTLS13: true, offersPostQuantum: false, offersECH: false)
        ledger.record(app: "a", posture, at: now)
        ledger.record(app: "a", posture, at: now.addingTimeInterval(-45 * 86_400))
        try await store.save(tlsPosture: ledger.takeDirty(), now: now)
        let rows = try await store.tlsPostureRows(now: now)
        #expect(rows.count == 1 && rows[0].counts == .init(hellos: 1, legacy: 0, tls13: 1, postQuantum: 0, ech: 0))
        var loaded = TlsPostureLedger()
        loaded.load(rows: rows)
        #expect(loaded.summary(for: "a", now: now)?.lacksPostQuantum == true)
    }

    @Test("The filter reads the posture of the first outbound bytes only when asked")
    func flow() throws {
        let endpoints = FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "203.0.113.9", remotePort: 443,
                                                 datagram: false, servicePort: 443)
        let hello = HelloBuilder(groups: [0x11EC], keyShareGroups: [0x11EC], ech: true).bytes()
        for reads in [false, true] {
            let engine = InspectionEngine(InspectionSettings(identifies: true, readsTlsPosture: reads))
            var flow = FlowInspection(endpoints, outboundLimit: 5 + ProtocolIdentifier.maximumRecord)
            _ = flow.consume(hello, at: 0, outbound: true, engine: engine)
            let report = flow.report(connectionID: "c", host: "example.test")
            #expect((report.tls?.offersPostQuantum == true) == reads)
            #expect(reads == (report.tls != nil))
        }
        #expect(!AppSettings().recordsTlsPosture)
        #expect(!InspectionSettings(identifies: false, readsTlsPosture: true).readsTlsPostureInForce)
    }
}
