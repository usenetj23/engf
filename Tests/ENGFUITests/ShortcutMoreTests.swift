import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Shortcuts more actions") struct ShortcutMoreTests {
    private func model(reading: Bool = true, lowering: Bool = false) -> AppModel {
        let m = T.model()
        m.updateSettings { $0.shortcutsMayReadConnections = reading; $0.shortcutsMayLowerProtection = lowering }
        return m
    }

    private func lock(_ m: AppModel) {
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
    }


    @Test func filterSetsAndClearsTheSharedScope() throws {
        let m = model()
        let apps = m.shortcutApplications
        #expect(apps.contains { $0.id == T.slack.id })
        try m.shortcutFilter(appID: T.slack.id, countryCode: nil, period: .h24)
        #expect(m.viewScope.app?.id == T.slack.id && m.viewScope.period == .h24 && m.viewScope.country == nil)
        try m.shortcutFilter(appID: nil, countryCode: "DE", period: nil)
        #expect(m.viewScope.app?.id == T.slack.id && m.viewScope.country?.code == "DE")
        m.shortcutClearFilter()
        #expect(!m.viewScope.isActive)
    }

    @Test func filterValidatesItsParameters() {
        let m = model()
        #expect(throws: ShortcutError.nothingToSet) { try m.shortcutFilter(appID: nil, countryCode: nil, period: nil) }
        #expect(throws: ShortcutError.unknownApplication) { try m.shortcutFilter(appID: "nope", countryCode: nil, period: nil) }
        #expect(throws: ShortcutError.unknownItem) { try m.shortcutFilter(appID: nil, countryCode: "ZZ", period: nil) }
        #expect(throws: ShortcutError.badValue) { try m.shortcutFilter(appID: nil, countryCode: nil, period: .m15) }
        #expect(!m.viewScope.isActive)
    }

    @Test func pickersAreEmptyAndFilterRefusedWithoutReadingPermission() {
        let m = model(reading: false)
        #expect(m.shortcutApplications.isEmpty && m.shortcutCountries.isEmpty)
        #expect(throws: ShortcutError.readingNotAllowed) { try m.shortcutFilter(appID: T.slack.id, countryCode: nil, period: nil) }
    }


    @Test func snapshotsRefuseWhenLockedOrInvalidAndRestoreNeedsPermission() async throws {
        let m = model()
        await #expect(throws: ShortcutError.badValue) { try await m.shortcutTakeSnapshot(name: "   ") }
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutCheckRestore(UUID()) }
        lock(m)
        await #expect(throws: ShortcutError.settingsLocked) { try await m.shortcutTakeSnapshot(name: "Before") }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        #expect(throws: ShortcutError.settingsLocked) { try m.shortcutCheckRestore(UUID()) }
        await #expect(throws: ShortcutError.settingsLocked) { try await m.shortcutRestoreSnapshot(UUID(), relaunch: false) }
    }

    @Test func restoringAnUnknownSnapshotIsAnError() async {
        let m = model(lowering: true)
        #expect(throws: ShortcutError.unknownItem) { try m.shortcutCheckRestore(UUID()) }
        await #expect(throws: ShortcutError.unknownItem) { try await m.shortcutRestoreSnapshot(UUID(), relaunch: false) }
    }

    @Test func reportNeedsReadingAndAFolderWhenAsked() async {
        await #expect(throws: ShortcutError.readingNotAllowed) { try await model(reading: false).shortcutReport(period: .week, saveToFolder: false) }
        await #expect(throws: ShortcutError.noReportFolder) { try await model().shortcutReport(period: .week, saveToFolder: true) }
    }

    @Test func reportIsAPDF() async throws {
        let report = try await model().shortcutReport(period: .week, saveToFolder: false)
        #expect(report.data.starts(with: Array("%PDF".utf8)) && report.name.hasSuffix(".pdf"))
    }

    @Test func openingAScreenValidatesTheIdentifier() throws {
        let m = model()
        #expect(m.shortcutScreens.count == Route.allCases.count)
        try m.shortcutOpen(screen: Route.detections.rawValue)
        #expect(m.route == .detections)
        #expect(throws: ShortcutError.unknownItem) { try m.shortcutOpen(screen: "nowhere") }
    }


    @Test func findingsAndIncidentsFilterByPriorityAndNeedReading() throws {
        let m = model()
        let now = Date()
        m.securityAlerts = [
            SecurityAlert(kind: .beacon, severity: .warning, message: "Regular calls", entity: "a.example", appNames: ["Slack"], occurredAt: now),
            SecurityAlert(kind: .threatHit, severity: .critical, message: "Known bad", entity: "b.example", appNames: ["Browser"], occurredAt: now.addingTimeInterval(-60)),
        ]
        #expect(try m.shortcutFindings(atLeast: nil, limit: 10).count == 2)
        let critical = try m.shortcutFindings(atLeast: .critical, limit: 10)
        #expect(critical.count == 1 && critical[0].hasPrefix("Critical, Threat Intel"))
        #expect(try m.shortcutFindings(atLeast: nil, limit: 1).count == 1)
        #expect(try m.shortcutIncidents(limit: 10).allSatisfy { $0.contains("confidence") })
        let closed = model(reading: false)
        #expect(throws: ShortcutError.readingNotAllowed) { try closed.shortcutFindings(atLeast: nil, limit: 5) }
        #expect(throws: ShortcutError.readingNotAllowed) { try closed.shortcutIncidents(limit: 5) }
    }

    @Test func detectionPolicyTightensFreelyAndLoosensWithPermission() throws {
        let m = model()
        try m.shortcutSetDetection("beacon", notify: true, webhook: nil, block: .day)
        #expect(m.detectionPolicy(for: .beacon).notify && m.detectionPolicy(for: .beacon).block == .day)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutSetDetection("beacon", notify: false, webhook: nil, block: nil) }
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutSetDetection("beacon", notify: nil, webhook: nil, block: DetectionPolicy.Block.none) }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        try m.shortcutSetDetection("beacon", notify: false, webhook: nil, block: DetectionPolicy.Block.none)
        #expect(m.detectionPolicy(for: .beacon) == DetectionPolicy())
        #expect(throws: ShortcutError.unknownItem) { try m.shortcutSetDetection("nothing", notify: true, webhook: nil, block: nil) }
        #expect(throws: ShortcutError.nothingToSet) { try m.shortcutSetDetection("beacon", notify: nil, webhook: nil, block: nil) }
    }

    @Test func detectionPolicyHonoursTheSettingsLock() throws {
        let m = model(lowering: true)
        lock(m)
        #expect(throws: ShortcutError.settingsLocked) { try m.shortcutSetDetection("beacon", notify: true, webhook: nil, block: nil) }
        #expect(m.detectionPolicy(for: .beacon) == DetectionPolicy())
    }


    @Test func featuresNeedInspectionBeforeTheyTurnOn() throws {
        let m = model()
        #expect(throws: ShortcutError.needsInspection) { try m.shortcutSet(.keepEvidence, on: true) }
        #expect(throws: ShortcutError.needsInspection) { try m.shortcutSet(.tlsPosture, on: true) }
        #expect(throws: ShortcutError.needsInspection) { try m.shortcutSet(.protocolMustMatchPort, on: true) }
        m.updateSettings { $0.inspectionEnabled = true; $0.intrusionDetection = true }
        try m.shortcutSet(.keepEvidence, on: true)
        try m.shortcutSet(.tlsPosture, on: true)
        try m.shortcutSet(.protocolMustMatchPort, on: true)
        #expect(m.settings.keepsEvidence && m.settings.recordsTlsPosture && m.settings.inspectionBlocksMismatch)
    }

    @Test func connectionRatesOnlyWarnFromAShortcut() throws {
        let m = model()
        try m.shortcutSet(.connectionRates, on: true)
        #expect(m.settings.connectionRates.mode == .warn)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutSet(.connectionRates, on: false) }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        try m.shortcutSet(.connectionRates, on: false)
        #expect(m.settings.connectionRates.mode == .off)
    }

    @Test func routingOffNeedsPermissionAndTheLock() throws {
        let m = model()
        #expect(m.settings.routingEnabled)
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutSet(.routingByRules, on: false) }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        lock(m)
        #expect(throws: ShortcutError.settingsLocked) { try m.shortcutSet(.routingByRules, on: false) }
        #expect(m.settings.routingEnabled)
    }

    @Test func syslogValidatesTheServerAndNeedsPermission() throws {
        let m = model()
        #expect(throws: ShortcutError.badValue) { try m.shortcutSetSyslog(on: true, server: nil) }
        #expect(throws: ShortcutError.badValue) { try m.shortcutSetSyslog(on: true, server: "not a host!") }
        #expect(throws: ShortcutError.loweringNotAllowed) { try m.shortcutSetSyslog(on: true, server: "logs.example:514") }
        m.updateSettings { $0.shortcutsMayLowerProtection = true }
        try m.shortcutSetSyslog(on: true, server: "logs.example:514")
        #expect(m.settings.syslogTarget == "logs.example:514")
        try m.shortcutSetSyslog(on: false, server: nil)
        #expect(m.settings.syslogTarget.isEmpty)
    }


    @Test func routingAndTagsReadOnlyWithPermission() throws {
        let m = model()
        #expect(try m.shortcutRouting().first?.hasPrefix("Routing: ") == true)
        #expect(try m.shortcutTags().isEmpty)
        let closed = model(reading: false)
        #expect(throws: ShortcutError.readingNotAllowed) { try closed.shortcutRouting() }
        #expect(throws: ShortcutError.readingNotAllowed) { try closed.shortcutTags() }
    }
}
