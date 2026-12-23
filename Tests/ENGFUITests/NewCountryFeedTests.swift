import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("New countries in the feed") struct NewCountryFeedTests {
    private func contact(_ code: String, host: String, daysAgo: Double, now: Date) -> Connection {
        Connection(app: AppIdentity(name: "Notes", path: "/usr/local/bin/notes", signing: CodeSigning(kind: .adHoc)),
                   endpoint: Endpoint(host: host, ip: "203.0.113.7", port: 443, transport: .tcp,
                                      geo: GeoLocation(city: "", country: code, countryCode: code, latitude: 0, longitude: 0)),
                   firstSeen: now.addingTimeInterval(-daysAgo * 86_400),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func theHistoryIsLearnedAtOnceAndClearedWithIt() {
        let m = AppModel.preview, now = Date()
        for day in 5 ... 20 { m.handle(.opened(contact("DE", host: "h\(day).example.org", daysAgo: Double(day), now: now))) }
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.countryWatch.isEmpty && !m.securityAlerts.contains { $0.kind == .newCountry })
        m.handle(.opened(contact("VN", host: "vn.example.org", daysAgo: 0, now: now)))
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.contains { $0.kind == .newCountry && $0.entity == "app:Notes" })
        m.updateSettings { $0.alertsIgnoredKinds = [SecurityAlertKind.newCountry.rawValue] }
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.securityAlerts.contains { $0.kind == .newCountry })
        m.clearHistory()
        #expect(m.countryWatch.isEmpty)
    }
}
