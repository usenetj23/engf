import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Desktop widgets") struct WidgetTests {
    private let secretHost = "secret-host.example.com"
    private let secretAddress = "203.0.113.77"

    private func directory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("engf-widget-ui-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func model(publishingTo dir: URL) -> AppModel {
        let m = AppModel.preview
        m.setMode(.alert)
        m.widgetPublisher = WidgetPublisher(directory: dir) {}
        return m
    }

    @Test func uninstallStopsWritingTheSnapshot() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let m = model(publishingTo: dir)
        m.publishWidgetSnapshot(now: Date(), inRate: 0, outRate: 0)
        #expect(WidgetSnapshotStore.read(from: dir) != nil)
        #expect(m.removeWidgetData(container: dir) == nil)
        #expect(m.widgetPublisher == nil)
        m.publishWidgetSnapshot(now: Date(), inRate: 0, outRate: 0)
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
    }

    @Test func noSnapshotUntilTheAppWritesOne() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
    }

    @Test func statusIsNeverClaimedAsActiveUnlessItIs() throws {
        let m = AppModel.preview
        for status in [FilterStatus.off, .monitoringOnly, .unavailable(reason: "Filter extension not installed")] {
            m.status = status
            let snapshot = m.widgetSnapshot(now: Date())
            #expect(snapshot.statusText == status.text)
            #expect(!snapshot.isFilterActive)
        }
        m.status = .active
        #expect(m.widgetSnapshot(now: Date()).isFilterActive)
    }

    @Test func theFileHoldsNoHostNamesAddressesOrMessages() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let m = model(publishingTo: dir)
        m.securityAlerts = [SecurityAlert(kind: .portScan, severity: .critical, message: "Scan from \(secretHost)", entity: secretAddress,
                                          appNames: ["Mail"], occurredAt: Date())]
        m.publishWidgetSnapshot(now: Date(), inRate: 10, outRate: 5)
        let text = try String(contentsOf: WidgetSnapshotStore.fileURL(in: dir), encoding: .utf8)
        #expect(!text.contains(secretHost) && !text.contains(secretAddress) && !text.contains("Scan from"))
        let snapshot = try #require(WidgetSnapshotStore.read(from: dir))
        #expect(snapshot.finding?.title == SecurityAlertKind.portScan.title)
        for needle in ["apiKey", "token", "password", "/Users/", "Library"] { #expect(!text.contains(needle)) }
    }

    @Test func onlyCriticalFindingsAreShown() throws {
        let m = AppModel.preview
        m.securityAlerts = [SecurityAlert(kind: .beacon, severity: .warning, message: "m", entity: "e", appNames: [], occurredAt: Date())]
        #expect(m.widgetSnapshot(now: Date()).finding == nil)
    }

    @Test func theSettingsLockHidesContent() throws {
        let m = AppModel.preview
        m.updateSettings { $0.settingsEditingProtected = true; $0.lockHidesContent = true }
        m.lockSettings()
        let snapshot = m.widgetSnapshot(now: Date())
        #expect(snapshot.isContentHidden && snapshot.profileName == nil && snapshot.deniedLast24h == nil)
        #expect(snapshot.topApps.isEmpty && snapshot.finding == nil)
    }

    @Test func turningWidgetsOffRemovesTheFile() throws {
        let dir = try directory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let m = model(publishingTo: dir)
        m.publishWidgetSnapshot(now: Date(), inRate: 0, outRate: 0)
        #expect(WidgetSnapshotStore.read(from: dir) != nil)
        m.updateSettings { $0.widgetsEnabled = false }
        m.publishWidgetSnapshot(now: Date(), inRate: 0, outRate: 0)
        #expect(WidgetSnapshotStore.read(from: dir) == nil)
    }

    @Test func aWidgetCanTurnLockdownOnButNotOff() throws {
        let m = AppModel.preview
        m.handleWidgetURL(WidgetLink.lockdownOn.url(token: m.widgetSnapshot(now: Date()).actionToken))
        #expect(m.lockdown)
        m.handleWidgetURL(try #require(URL(string: "engf://widget/lockdown-off")))
        #expect(m.lockdown)
        m.handleWidgetURL(WidgetLink.openAlerts.url)
        #expect(m.lockdown && m.pause == nil)
    }

    @Test func lockdownFromAnAddressWithoutTheWidgetsTokenOnlyOpensSettings() throws {
        let m = AppModel.preview
        m.handleWidgetURL(WidgetLink.lockdownOn.url)
        m.handleWidgetURL(WidgetLink.lockdownOn.url(token: UUID().uuidString))
        #expect(!m.lockdown)
        let snapshot = m.widgetSnapshot(now: Date())
        let data = try WidgetSnapshotCodec.encode(snapshot)
        #expect(snapshot.actionToken != nil && WidgetSnapshotCodec.decode(data)?.actionToken == snapshot.actionToken)
    }

    @Test func aWidgetLinkChangesNothingWhileWidgetsAreOff() {
        let m = AppModel.preview
        m.updateSettings { $0.widgetsEnabled = false }
        m.handleWidgetURL(WidgetLink.lockdownOn.url)
        #expect(!m.lockdown)
    }

    @Test func opensAScreenWithoutChangingTheMode() {
        let m = AppModel.preview
        m.setMode(.silentDeny)
        m.handleWidgetURL(WidgetLink.openAlerts.url)
        #expect(m.route == .alerts && m.mode == .silentDeny)
    }

    @Test func settingsDefaultOnAndDecodeFromOlderFiles() throws {
        #expect(AppSettings().widgetsEnabled)
        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(decoded.widgetsEnabled)
    }
}
