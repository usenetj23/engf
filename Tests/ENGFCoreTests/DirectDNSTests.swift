import Foundation
import Testing
@testable import ENGFCore

@Suite("Direct DNS queries")
struct DirectDNSTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let own = "com.example.engf"

    private func query(_ app: String, ip: String, port: UInt16 = 53, path: String? = nil, identifier: String? = nil,
                       bundleID: String? = nil, ago: TimeInterval = 30) -> Connection {
        let kind: CodeSigning.Kind = path == "/usr/sbin/mDNSResponder" ? .appleSystem : .unsigned
        var signing = CodeSigning(kind: kind, identifier: identifier)
        if bundleID?.hasPrefix(own) == true { signing = OwnSignature.fixtureSigning }
        var identity = AppIdentity(name: app, path: path ?? "/tmp/\(app)", signing: signing)
        identity.bundleID = bundleID
        return Connection(app: identity, endpoint: Endpoint(host: nil, ip: ip, port: port, transport: port == 853 ? .tcp : .udp),
                          bytesSent: 40, bytesReceived: 200, connectionCount: 1,
                          firstSeen: now.addingTimeInterval(-ago), lastSeen: now.addingTimeInterval(-ago),
                          verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private func findings(_ connections: [Connection], known: Set<String> = ["192.168.1.1"]) -> [SecurityAlert] {
        findings(connections) { known }
    }

    private func findings(_ connections: [Connection], servers: @escaping () -> Set<String>) -> [SecurityAlert] {
        var watch = ProgramWatch()
        watch.ownBundleID = own
        watch.dnsServers = servers
        return watch.findings(in: connections, now: now).dnsServers
    }

    @Test func aProgramAskingAServerOfItsOwnIsOneWarningAboutThatServer() throws {
        let found = findings([query("dropper", ip: "167.17.178.103"), query("dropper", ip: "167.17.178.103", port: 853),
                              query("python3", ip: "167.17.178.103")])
        let alert = try #require(found.first)
        #expect(found.count == 1)
        #expect(alert.kind == .directDNS && alert.severity == .warning && alert.entity == "167.17.178.103")
        #expect(alert.appNames == ["dropper", "python3"])
        #expect(alert.message.contains("DNS, DNS over TLS"))
    }

    @Test func theSystemResolverEngfAndTheNetworksOwnServersAreNot() {
        let found = findings([
            query("mDNSResponder", ip: "1.1.1.1", path: "/usr/sbin/mDNSResponder", identifier: "com.apple.mDNSResponder"),
            query("eNGF Filter", ip: "9.9.9.9", bundleID: own + ".filter"),
            query("Chrome", ip: "192.168.1.1"),
            query("dig", ip: "127.0.0.1"),
            query("curl", ip: "167.17.178.103", port: 443),
        ])
        #expect(found.isEmpty)
    }

    @Test func olderQueriesAreNotJudgedAgainstTodaysServers() {
        #expect(findings([query("dig", ip: "8.8.8.8", ago: 601)]).isEmpty)
        #expect(findings([query("dig", ip: "8.8.8.8", ago: 600)]).count == 1)
    }

    @Test func theSystemsServersAreReadOnlyWhenThereIsAQueryToJudge() {
        var reads = 0
        _ = findings([query("curl", ip: "8.8.8.8", port: 443)]) { reads += 1; return [] }
        #expect(reads == 0)
        _ = findings([query("dig", ip: "8.8.8.8")]) { reads += 1; return [] }
        #expect(reads == 1)
    }
}
