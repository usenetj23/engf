import Foundation
import Network
import Testing
@testable import ENGFCore

@Suite("Syslog transport") struct SyslogTransportTests {
    @Test func octetCountingCountsBytesNotCharacters() {
        #expect(String(decoding: SyslogFraming.octetCounted("hello"), as: UTF8.self) == "5 hello")
        #expect(String(decoding: SyslogFraming.octetCounted("zażółć"), as: UTF8.self) == "10 zażółć")
        #expect(String(decoding: SyslogFraming.octetCounted(""), as: UTF8.self) == "0 ")
    }

    @Test func queueDropsTheOldestAndCountsThem() {
        var queue = SyslogQueue(capacity: 3)
        queue.enqueue(["a", "b"])
        #expect(queue.dropped == 0)
        queue.enqueue(["c", "d", "e"])
        #expect(queue.messages == ["c", "d", "e"])
        #expect(queue.dropped == 2)
        queue.requeueFront(["x"])
        #expect(queue.messages == ["c", "d", "e"])
        #expect(queue.count == 3)
        #expect(queue.dropped == 3)
        #expect(queue.drain().count == 3)
        #expect(queue.count == 0)
    }

    @Test func defaultQueueHoldsAThousand() {
        var queue = SyslogQueue()
        queue.enqueue((0..<1200).map(String.init))
        #expect(queue.count == 1000)
        #expect(queue.dropped == 200)
        #expect(queue.messages.first == "200")
    }

    @Test func backoffDoublesAndStopsAtAMinute() {
        #expect(SyslogBackoff.delay(afterFailures: 0) == 0)
        #expect(SyslogBackoff.delay(afterFailures: 1) == 1)
        #expect(SyslogBackoff.delay(afterFailures: 2) == 2)
        #expect(SyslogBackoff.delay(afterFailures: 5) == 16)
        #expect(SyslogBackoff.delay(afterFailures: 50) == 60)
    }

    @Test func pinParsesHexInSeveralWritings() {
        let hex = String(repeating: "ab", count: 32)
        #expect(SyslogPin.parse(hex)?.count == 32)
        #expect(SyslogPin.parse(Array(repeating: "AB", count: 32).joined(separator: ":")) == SyslogPin.parse(hex))
        #expect(SyslogPin.parse("abcd") == nil)
        #expect(SyslogPin.parse(String(repeating: "zz", count: 32)) == nil)
    }

    @Test func pinMatchesOnlyTheSameCertificate() {
        let der = Data("certificate one".utf8)
        let pin = SyslogPin.fingerprint(ofLeaf: der)
        #expect(SyslogPin.matches(leaf: der, pin: pin))
        #expect(!SyslogPin.matches(leaf: Data("certificate two".utf8), pin: pin))
    }

    @Test func targetUsesTheTransportsDefaultPort() {
        #expect(SyslogTarget("siem.example")?.port == 514)
        #expect(SyslogTarget("siem.example", transport: .tcp)?.port == 514)
        #expect(SyslogTarget("siem.example", transport: .tls)?.port == 6514)
        #expect(SyslogTarget("siem.example:7000", transport: .tls)?.port == 7000)
    }

    @Test func aBadFingerprintRefusesToSend() {
        #expect(SyslogTarget("siem.example", transport: .tls, pin: "not a fingerprint") == nil)
        #expect(SyslogTarget("siem.example", transport: .tls, pin: String(repeating: "0f", count: 32))?.pin?.count == 32)
        #expect(SyslogTarget("siem.example", transport: .tls, pin: "")?.pin == nil)
        #expect(SyslogTarget("siem.example", transport: .tcp, pin: "garbage")?.pin == nil)
    }

    @Test func olderSettingsDecodeAsUDPWithoutAPin() throws {
        let old = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"syslogTarget":"siem.example:1514","syslogFormat":"cef"}"#.utf8))
        #expect(old.syslogTransport == .udp)
        #expect(old.syslogPinnedSHA256.isEmpty)
        #expect(old.syslogTarget == "siem.example:1514")
        let unknown = try JSONDecoder().decode(AppSettings.self, from: Data(#"{"syslogTransport":"carrier pigeon"}"#.utf8))
        #expect(unknown.syslogTransport == .udp)
    }

    @Test func transportSettingsRoundTrip() throws {
        var settings = AppSettings()
        settings.syslogTransport = .tls
        settings.syslogPinnedSHA256 = String(repeating: "ab", count: 32)
        let read = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(read.syslogTransport == .tls)
        #expect(read.syslogPinnedSHA256 == settings.syslogPinnedSHA256)
    }

    @Test func importedSettingsKeepThisMacsTransport() {
        var local = AppSettings()
        local.syslogTransport = .tls
        local.syslogPinnedSHA256 = String(repeating: "cd", count: 32)
        let imported = AppSettings()
        let kept = imported.keepingLocal(from: local)
        #expect(kept.syslogTransport == .tls)
        #expect(kept.syslogPinnedSHA256 == local.syslogPinnedSHA256)
    }

    @Test func statusSummaryNamesTheStateQueueAndError() {
        var status = SyslogStatus()
        #expect(status.summary == "Not connected")
        status.state = .waiting; status.queued = 4; status.dropped = 2; status.lastError = "Connection refused"
        #expect(status.summary == "Waiting to reconnect, 4 queued, 2 dropped, Connection refused")
        status.state = .connected; status.queued = 0; status.dropped = 0
        #expect(status.summary == "Connected")
    }

    @Test func aRefusedCertificateIsNamedInWords() {
        #expect(SyslogForwarder.describe(.tls(errSSLBadCert)) == "The server certificate was not accepted (TLS error -9808)")
        #expect(SyslogForwarder.describe(.tls(errSSLHostNameMismatch)) == "The server certificate was not accepted (TLS error -9843)")
        #expect(SyslogForwarder.describe(.tls(errSSLProtocol)) == "TLS error -9800")
    }

    @Test func tcpSendsLengthFramedMessagesToARealListener() async throws {
        let received = Received()
        let listener = try NWListener(using: .tcp, on: .any)
        listener.newConnectionHandler = { connection in
            connection.start(queue: .global())
            @Sendable func read() {
                connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, done, _ in
                    if let data { received.append(data) }
                    if !done { read() }
                }
            }
            read()
        }
        let ready = Received()
        listener.stateUpdateHandler = { if case .ready = $0 { ready.append(Data([1])) } }
        listener.start(queue: .global())
        defer { listener.cancel() }
        try await wait { !ready.data.isEmpty }
        let port = try #require(listener.port?.rawValue)

        let forwarder = SyslogForwarder()
        let target = try #require(SyslogTarget("127.0.0.1:\(port)", transport: .tcp))
        forwarder.send(target, ["first", "zażółć"])
        try await wait { received.string.contains("zażółć") }
        #expect(received.string == "5 first10 zażółć")
        forwarder.stop()
    }

    private func wait(_ condition: @escaping @Sendable () -> Bool) async throws {
        for _ in 0..<100 where !condition() { try await Task.sleep(for: .milliseconds(50)) }
        try #require(condition())
    }
}

private final class Received: @unchecked Sendable {
    private let lock = NSLock()
    private var bytes = Data()
    func append(_ more: Data) { lock.lock(); bytes.append(more); lock.unlock() }
    var data: Data { lock.lock(); defer { lock.unlock() }; return bytes }
    var string: String { String(decoding: data, as: UTF8.self) }
}
