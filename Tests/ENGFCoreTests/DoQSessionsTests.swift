import Foundation
import Network
import Testing
@testable import ENGFCore

@Suite("DNS over QUIC sessions") struct DoQSessionsTests {
    private final class Count: @unchecked Sendable {
        private let lock = NSLock()
        private var n = 0
        var value: Int { lock.withLock { n } }
        func add() { lock.withLock { n += 1 } }
    }

    @Test func queriesThatArriveTogetherShareOneConnection() async throws {
        let count = Count()
        let sessions = DoQSessions { host, port, _, _ in
            count.add()
            try await Task.sleep(for: .milliseconds(50))
            return NWConnectionGroup(with: NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!)),
                                     using: NWParameters(quic: NWProtocolQUIC.Options(alpn: ["doq"])))
        }
        let groups = try await withThrowingTaskGroup(of: ObjectIdentifier.self) { group in
            for _ in 0..<5 { group.addTask { ObjectIdentifier(try await sessions.group(host: "dns.example", port: 853, timeout: 1).0) } }
            return try await group.reduce(into: Set<ObjectIdentifier>()) { $0.insert($1) }
        }
        #expect(count.value == 1 && groups.count == 1)
        sessions.drop(host: "dns.example", port: 853)
    }

    @Test func aFailedConnectIsNotKeptAndTheNextQueryTriesAgain() async {
        let count = Count()
        let sessions = DoQSessions { _, _, _, _ in count.add(); throw DNSQueryTransportError.timedOut }
        _ = try? await sessions.group(host: "dns.example", port: 853, timeout: 1)
        _ = try? await sessions.group(host: "dns.example", port: 853, timeout: 1)
        #expect(count.value == 2)
    }

    @Test func otherAddressesGetTheirOwnConnection() async throws {
        let count = Count()
        let sessions = DoQSessions { host, port, _, addresses in
            count.add()
            let at = addresses.first ?? host
            return NWConnectionGroup(with: NWMultiplexGroup(to: .hostPort(host: NWEndpoint.Host(at), port: NWEndpoint.Port(rawValue: port)!)),
                                     using: NWParameters(quic: NWProtocolQUIC.Options(alpn: ["doq"])))
        }
        _ = try await sessions.group(host: "dns.example", port: 853, timeout: 1, addresses: ["192.0.2.1"])
        _ = try await sessions.group(host: "dns.example", port: 853, timeout: 1, addresses: ["198.51.100.9"])
        #expect(count.value == 2)
        sessions.drop(host: "dns.example", port: 853, addresses: ["192.0.2.1"])
        sessions.drop(host: "dns.example", port: 853, addresses: ["198.51.100.9"])
    }
}
