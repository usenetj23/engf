import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Connection rates in the model") struct ConnectionRatesModelTests {
    private let uploader = AppIdentity(name: "Uploader", bundleID: "com.example.uploader", path: "/Applications/Uploader.app/Contents/MacOS/Uploader",
                                       signing: .developer("Example", team: "ABCDE12345"))

    private func burst(_ m: AppModel, app: AppIdentity, count: Int) {
        for i in 0 ..< count {
            m.handle(.opened(T.flow(app, host: "h\(i).example", ip: "198.51.100.\(i + 1)", port: 443)))
        }
        m.refreshConnections()
    }

    @Test func nothingHappensWhileTheOptionsAreOff() {
        let m = AppModel.preview
        burst(m, app: uploader, count: 40)
        _ = m.refreshAttackPatterns(now: Date(), ignoredKinds: [], ignoredHosts: [])
        #expect(m.stickyAlerts.values.allSatisfy { $0.kind != .connectionRate })
        #expect(m.connectionRates.trackedApps == 0 && !m.rules.contains { $0.name.hasPrefix("Connection rate limit") })
    }

    @Test func warnRaisesOneFindingAndBlocksNothing() {
        let m = AppModel.preview
        m.updateSettings(by: .user) { $0.connectionRates = ConnectionRatePolicy(mode: .warn, maxConnections: 10) }
        burst(m, app: uploader, count: 15)
        _ = m.refreshAttackPatterns(now: Date(), ignoredKinds: [], ignoredHosts: [])
        #expect(m.stickyAlerts.values.filter { $0.kind == .connectionRate }.count == 1)
        #expect(!m.rules.contains { $0.name.hasPrefix("Connection rate limit") })
    }

    @Test func blockInstallsOneTemporaryDenyRuleThatExpires() throws {
        let m = AppModel.preview
        m.updateSettings(by: .user) { $0.connectionRates = ConnectionRatePolicy(mode: .block, maxConnections: 10, blockMinutes: 15) }
        burst(m, app: uploader, count: 15)
        let now = Date()
        _ = m.refreshAttackPatterns(now: now, ignoredKinds: [], ignoredHosts: [])
        let rule = try #require(m.rules.first { $0.name == "Connection rate limit: Uploader" })
        #expect(rule.action == .deny && rule.condition.direction == .outgoing && rule.notes == AppModel.temporaryNote)
        #expect(rule.lifetime == .until(now.addingTimeInterval(900)))
        #expect(m.rules.filter { $0.name == rule.name }.count == 1)
        burst(m, app: uploader, count: 15)
        _ = m.refreshAttackPatterns(now: now.addingTimeInterval(1), ignoredKinds: [], ignoredHosts: [])
        #expect(m.rules.filter { $0.name == rule.name }.count == 1, "a running block is not made twice")
    }

    @Test func appleSoftwareIsOnlyWarnedAbout() {
        let m = AppModel.preview
        m.updateSettings(by: .user) { $0.connectionRates = ConnectionRatePolicy(mode: .block, maxConnections: 10) }
        burst(m, app: T.browser, count: 15)
        _ = m.refreshAttackPatterns(now: Date(), ignoredKinds: [], ignoredHosts: [])
        #expect(m.stickyAlerts.values.contains { $0.kind == .connectionRate })
        #expect(!m.rules.contains { $0.name.hasPrefix("Connection rate limit") })
    }

    @Test func aRecentNetworkChangeSilencesRates() {
        let m = AppModel.preview
        m.updateSettings(by: .user) { $0.connectionRates = ConnectionRatePolicy(mode: .block, maxConnections: 10) }
        m.lastNetworkChange = Date()
        burst(m, app: uploader, count: 15)
        _ = m.refreshAttackPatterns(now: Date(), ignoredKinds: [], ignoredHosts: [])
        #expect(m.stickyAlerts.values.allSatisfy { $0.kind != .connectionRate })
        #expect(!m.rules.contains { $0.name.hasPrefix("Connection rate limit") })
    }
}
