import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Upload findings in the feed") struct UploadSpikeFeedTests {
    private static let megabyte: UInt64 = 1_048_576

    private func upload(_ name: String, megabytes: UInt64, port: UInt16 = 443, at date: Date) -> Connection {
        let app = AppIdentity(name: name, bundleID: "com.example.\(name)", path: "/Applications/\(name).app/Contents/MacOS/\(name)",
                              signing: .developer("Example", team: "ABCDE12345"))
        return Connection(app: app, endpoint: Endpoint(host: "files.example.org", ip: "198.51.100.7", port: port, transport: .tcp),
                          bytesSent: megabytes * Self.megabyte, firstSeen: date,
                          verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test", wouldHave: .ask))
    }

    @Test func anUploadToAServerQuietForDaysCountsAfterALaunch() async throws {
        let store = try Store(location: .memory), old = upload("Uploader", megabytes: 7_000, at: Date().addingTimeInterval(-9 * 86_400))
        try await store.save(connections: [old])
        let m = AppModel(store: store)
        await m.start()
        m.refreshSecurityIntelligence()
        #expect(spikes(m).isEmpty)
        m.handle(.opened(upload("Uploader", megabytes: 0, at: Date())))
        m.handle(.traffic(id: old.id, bytesSent: 80 * Self.megabyte, bytesReceived: 0, at: Date()))
        m.refreshSecurityIntelligence()
        #expect(spikes(m).first?.message.contains("sent 80 MB") == true)
    }

    private func spikes(_ m: AppModel) -> [SecurityAlert] { m.securityAlerts.filter { $0.kind == .uploadSpike } }

    @Test func aFindingOutlivesTheHourAndASmallerOneDoesNotReplaceIt() {
        let m = AppModel.preview, start = Date().addingTimeInterval(-3 * 3_600)
        m.handle(.opened(upload("Uploader", megabytes: 5_000, at: start)))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(30))
        #expect(spikes(m).count == 1)
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(7_200))
        #expect(spikes(m).first?.message.contains("sent 5000 MB") == true)
        m.handle(.opened(upload("Other", megabytes: 60, port: 8_443, at: start.addingTimeInterval(7_300))))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(7_330))
        #expect(spikes(m).count == 1)
        #expect(spikes(m).first?.message.contains("sent 5000 MB") == true)
    }

    @Test func withinTheHourTheLargerOfTwoProgramsIsNamed() {
        let m = AppModel.preview, start = Date().addingTimeInterval(-3_000)
        m.handle(.opened(upload("Uploader", megabytes: 5_000, at: start)))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(30))
        m.handle(.opened(upload("Other", megabytes: 60, port: 8_443, at: start.addingTimeInterval(1_200))))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(1_230))
        #expect(spikes(m).first?.message.contains("Uploader sent 5000 MB") == true)
        #expect(spikes(m).first?.appNames == ["Other", "Uploader"])
    }

    @Test func aNewUploadShowsAfterTheUserClearedTheOldOne() {
        let m = AppModel.preview, start = Date().addingTimeInterval(-3 * 3_600)
        m.handle(.opened(upload("Uploader", megabytes: 5_000, at: start)))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(30))
        m.updateSettings { $0.alertsClearedAt = start.addingTimeInterval(3_700) }
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(7_200))
        #expect(spikes(m).isEmpty)
        m.handle(.opened(upload("Other", megabytes: 60, port: 8_443, at: start.addingTimeInterval(7_300))))
        m.refreshSecurityIntelligence(now: start.addingTimeInterval(7_330))
        #expect(spikes(m).first?.message.contains("sent 60 MB") == true)
    }
}
