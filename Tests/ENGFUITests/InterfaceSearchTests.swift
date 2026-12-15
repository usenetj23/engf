import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Network Monitor search by interface") struct InterfaceSearchTests {
    private func connection(on interface: NetworkInterface) -> Connection {
        Connection(app: AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: "chat.example", ip: "192.0.2.7", port: 443, transport: .tcp),
                   interface: interface, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func theInterfaceIsSearchedWhileItsColumnIsShown() throws {
        let m = AppModel(store: try Store(location: .memory))
        let tunnel = connection(on: NetworkInterface(name: "utun4", kind: .vpn))
        m.searchText = "utun"
        m.monitorShowsInterface = true
        #expect(m.matchesSearch(tunnel) && !m.matchesSearch(connection(on: .wifi)))
        m.searchText = "vpn"
        #expect(m.matchesSearch(tunnel))
        m.monitorShowsInterface = false
        #expect(!m.matchesSearch(tunnel))
    }
}
