import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct DNSBypassModelTests {
    @Test func theAnswerOfTheSystemDecidesAndOfflineChangesNothing() async throws {
        let m = AppModel(store: try Store(location: .memory))
        m.updateSettings { $0.dnsProtectionEnabled = true }
        m.askSystemResolver = { _ in false }
        await m.checkDNSBypass()
        #expect(!m.dnsBypassed)
        m.setDNSProxyState(.active)
        await m.checkDNSBypass()
        #expect(m.dnsBypassed)
        m.askSystemResolver = { _ in nil }
        await m.checkDNSBypass()
        #expect(m.dnsBypassed)
        m.askSystemResolver = { _ in true }
        await m.checkDNSBypass()
        #expect(!m.dnsBypassed)
    }
}
