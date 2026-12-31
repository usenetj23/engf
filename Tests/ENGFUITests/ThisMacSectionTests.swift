import AppKit
import Foundation
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("This Mac") struct ThisMacSectionTests {
    static let launchd = AppIdentity(name: "launchd", path: "/sbin/launchd", signing: .apple)

    static var measuredSettings: MacSettings {
        var settings = MacSettings()
        settings.firewall = .on; settings.stealthMode = .on; settings.blockAllIncoming = .off; settings.allowsSignedDownloads = .on
        settings.airDrop = .off; settings.airDropEveryone = .off
        settings.screenSharing = .on; settings.remoteManagement = .on; settings.remoteLogin = .off; settings.fileSharing = .off
        settings.remoteAppleEvents = .off; settings.httpServer = .off; settings.internetSharing = .off; settings.nfsExports = .off
        settings.printerSharing = .off; settings.mediaSharing = .on; settings.mediaPublicSharing = .off
        settings.vncLegacyPasswords = .on; settings.insecureKeyExchange = .on
        return settings
    }

    static var measuredSockets: [ListeningSocket] {
        let airPlay = AppIdentity(name: "AirPlay Receiver", path: "/usr/libexec/AirPlayXPCHelper", signing: .apple)
        let ard = AppIdentity(name: "ARDAgent", path: "/System/Library/CoreServices/RemoteManagement/ARDAgent.app", signing: .apple)
        let media = AppIdentity(name: "mediasharingd", path: "/usr/libexec/mediasharingd", signing: .apple)
        return [ListeningSocket(app: launchd, pid: 1, address: "*", port: 5900), ListeningSocket(app: ard, pid: 2, address: "*", port: 3283),
                ListeningSocket(app: airPlay, pid: 3, address: "*", port: 5000), ListeningSocket(app: airPlay, pid: 3, address: "*", port: 7000),
                ListeningSocket(app: media, pid: 4, address: "*", port: 3689)]
    }

    static var measuredCheckup: SecurityCheckupReport {
        SecurityCheckupReport(items: [
            SecurityCheckItem(id: "sip", title: "System Integrity Protection (SIP)", category: .system, severity: .info, status: .pass,
                              detail: "System Integrity Protection is enabled."),
            SecurityCheckItem(id: "filevault", title: "FileVault disk encryption", category: .system, severity: .info, status: .pass,
                              detail: "FileVault is on."),
        ])
    }

    static func model() -> AppModel {
        let m = T.model()
        let sockets = measuredSockets, settings = measuredSettings, checkup = measuredCheckup
        m.listeningScanner = { sockets }
        m.macReader = { _ in (settings, checkup) }
        return m
    }

    static func checked() async -> AppModel {
        let m = model()
        await m.checkThisMac()?.value
        return m
    }

    @Test func checkThisMacCountsTheMeasuredMac() async {
        let m = await Self.checked()
        let check = m.macCheck
        #expect(m.macCheckRunning == false)
        #expect(check?.attentionCount == 7)
        #expect(check?.exposure.first { $0.id == "screenSharing" }?.detail.contains("port 5900") == true)
    }

    @Test func socketsThatCannotBeReadAreNotClosedPorts() async {
        let m = Self.model()
        m.listeningScanner = { nil }
        await m.checkThisMac()?.value
        let screen = m.macCheck?.exposure.first { $0.id == "screenSharing" }
        #expect(screen?.state == .unknown && screen?.detail == "Status unknown")
    }

    @Test func theMonitorKeepsTheSocketsItCannotReadAgain() async {
        let m = Self.model()
        await m.refreshListening()
        m.listeningScanner = { nil }
        await m.refreshListening()
        #expect(m.listeningSockets == Self.measuredSockets)
    }

    @Test func readsNothingWithoutAReader() {
        let m = T.model()
        #expect(m.checkThisMac() == nil)
        #expect(m.macCheck == nil && m.macCheckRunning == false)
    }

    @Test func protectionHealthLeadsToTheAudit() {
        let m = T.model()
        m.showThisMacInAudit()
        #expect(m.route == .alerts)
        #expect(m.auditRequested)
    }

    @Test func theExposureProbeReadsTheProtectionDirectly() throws {
        let m = T.model()
        m.network.interfaces = [.ethernet]
        let posture = m.macExposurePosture(now: Date())
        #expect(posture.interface == .ethernet)
        #expect(posture.deniesIncoming == (m.lockdown || m.activeProfile?.incomingDefault == .deny))
        #expect(m.lastRuleSuggestions == nil, "no Tidy Up analysis for the exposure check")
    }

    @Test func paneURLs() {
        #expect(SystemSettingsPane(.sharing).url.absoluteString == "x-apple.systempreferences:com.apple.Sharing-Settings.extension")
        #expect(SystemSettingsPane(.firewall).url.absoluteString == "x-apple.systempreferences:com.apple.Network-Settings.extension?Firewall")
    }

    @Test func textsUseNoForbiddenCharacters() async throws {
        let m = await Self.checked()
        let check = try #require(m.macCheck)
        var texts = check.exposure.flatMap { [$0.title, $0.detail, $0.help] } + (0...3).map(ThisMacSection.countText)
        let source = try String(contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../Sources/ENGFUI/Screens/Alerts/ThisMacSection.swift").standardized, encoding: .utf8)
        texts += source.split(separator: "\n").filter { $0.contains("\"") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.map(String.init)
        let forbidden = "\u{2013}\u{2014}\u{00B7}\u{2022}"
        #expect(texts.filter { $0.contains(where: forbidden.contains) } == [])
    }

    @Test func renderCard() async throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let m = await Self.checked()
        let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: m.auditPosture(now: Date()), now: Date())
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(ScrollView { SecurityAuditCard(audit: audit).padding() }.environment(m),
                                     size: CGSize(width: 900, height: 820), appearance: scheme,
                                     to: out.appendingPathComponent("audit-this-mac-\(name).png"))
        }
    }
}
