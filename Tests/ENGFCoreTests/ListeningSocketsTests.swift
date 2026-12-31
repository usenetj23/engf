import Foundation
import Network
import Testing
@testable import ENGFCore

@Suite("Listening sockets") struct ListeningSocketsTests {
    @Test func readsTheListeningRowsAndMergesBothAddressFamilies() {
        let output = """
        ,interface,state,bytes_in,bytes_out,
        launchd.1,,,0,0,
        tcp6 *.5900<->*.*,,Listen,,,
        tcp4 *:5900<->*:*,,Listen,,,
        tcp4 127.0.0.1:8021<->*:*,lo0,Listen,,,
        My, App.77,,,10,20,
        tcp4 192.168.1.2:51294<->17.57.146.23:5223,en0,Established,10,20,
        tcp6 ::1.631<->*.*,lo0,Listen,,,
        """

        let sockets = ListeningSockets.parse(output)

        #expect(sockets == [
            .init(pid: 1, name: "launchd", address: "*", port: 5900),
            .init(pid: 1, name: "launchd", address: "127.0.0.1", port: 8021),
            .init(pid: 77, name: "My, App", address: "::1", port: 631),
        ])
    }

    @Test(.disabled(if: ProcessInfo.processInfo.environment["CI"] != nil, "Hosted runners may not allow nettop"))
    func findsAPortThisProcessOpens() async throws {
        let listener = try NWListener(using: .tcp)
        listener.newConnectionHandler = { $0.cancel() }
        await withCheckedContinuation { done in
            listener.stateUpdateHandler = { if case .ready = $0 { done.resume() } }
            listener.start(queue: .global())
        }
        defer { listener.cancel() }
        let port = try #require(listener.port?.rawValue)

        let found = try #require(await ListeningSockets.scan())

        #expect(found.contains { $0.port == port && $0.pid == ProcessInfo.processInfo.processIdentifier })
    }
}
