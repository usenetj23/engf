import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Local services model") struct LocalServiceModelTests {
    @Test func remembersWhoConnected() throws {
        let m = AppModel(store: try Store(location: .memory))
        var service = LocalService(pid: 10, process: "python", port: 8000, addresses: ["127.0.0.1"])
        service.clients = [.init(address: "127.0.0.1", port: 50_001, process: "node", pid: 11, fromNetwork: false)]
        m.apply(services: [service], runningMCP: [], now: Date(timeIntervalSince1970: 1))
        service.clients = []
        m.apply(services: [service], runningMCP: [], now: Date(timeIntervalSince1970: 2))
        #expect(m.runningMCP == [])
        m.apply(services: [service], runningMCP: nil, now: Date(timeIntervalSince1970: 2))
        #expect(m.runningMCP == nil)
        #expect(m.localServices.first?.clients.isEmpty == true)
        #expect(m.seenClients[service.id] == ["node": Date(timeIntervalSince1970: 1)])
    }
}
