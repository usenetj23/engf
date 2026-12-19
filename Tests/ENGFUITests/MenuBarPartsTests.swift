import CoreGraphics
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Menu bar panel parts") struct MenuBarPartsTests {
    @Test func statusDetailExplainsEveryStateThatDoesNotFilter() {
        #expect(MenuBarHeader.statusDetail(.active, filterEnabled: true, reason: nil) == nil)
        let off = MenuBarHeader.statusDetail(.off, filterEnabled: false, reason: nil)
        #expect(off?.hasPrefix("Connections are not being filtered.") == true)
        #expect(MenuBarHeader.statusDetail(.active, filterEnabled: false, reason: nil) == off)
        #expect(MenuBarHeader.statusDetail(.monitoringOnly, filterEnabled: true, reason: nil)?.hasPrefix("Connections are observed") == true)
        #expect(MenuBarHeader.statusDetail(.unavailable(reason: "x"), filterEnabled: true, reason: nil)?.hasPrefix("eNGF can’t filter") == true)
    }

    @Test func statusDetailPutsTheReasonFirstAsASentence() {
        #expect(MenuBarHeader.statusDetail(.active, filterEnabled: true, reason: "Extension restarted") == "Extension restarted.")
        #expect(MenuBarHeader.statusDetail(.active, filterEnabled: true, reason: "Stalled.") == "Stalled.")
        let both = MenuBarHeader.statusDetail(.monitoringOnly, filterEnabled: true, reason: "No extension")
        #expect(both == "No extension. Connections are observed and logged, but none are blocked or asked about.")
    }

    @Test func markLabelNamesAStalledFilterBeforeAPause() {
        #expect(MenuBarIconLook.markLabel(paused: false, stalled: false, monitoringOnly: false) == "eNGF")
        #expect(MenuBarIconLook.markLabel(paused: true, stalled: false, monitoringOnly: false) == "eNGF, protection paused")
        #expect(MenuBarIconLook.markLabel(paused: true, stalled: true, monitoringOnly: false) == "eNGF, not filtering")
        #expect(MenuBarIconLook.markLabel(paused: false, stalled: true, monitoringOnly: true) == "eNGF, not filtering, monitoring only")
    }

    @Test func stackedAddsSpacingBetweenNeighboursOnly() {
        #expect(MenuBarMetrics.stacked([]) == 0)
        #expect(MenuBarMetrics.stacked([10]) == 10)
        #expect(MenuBarMetrics.stacked([10, 20, 30]) == 60 + MenuBarMetrics.spacing * 2)
        #expect(MenuBarMetrics.tiles == MenuBarMetrics.tile * 2 + MenuBarMetrics.spacing)
        #expect(MenuBarMetrics.topApps == CGFloat(10 * 2 + 16 + 3 * 28))
        #expect(MenuBarMetrics.findings == CGFloat(10 * 2 + 16 + 2 * 36))
    }

    @Test func dnsEncryptionExceptionsNeedARunningProxy() {
        let tls = "dns.quad9.net:853"
        #expect(DNSEncryption(enabled: true, upstream: tls, resolverRunning: true, proxyActive: false, bypassed: true) == .localOnly)
        #expect(DNSEncryption(enabled: true, upstream: tls, resolverRunning: true, proxyActive: false, health: .noneAnswers(failing: "a")) == .localOnly)
        #expect(DNSEncryption(enabled: true, upstream: tls, resolverRunning: false, proxyActive: true, health: .noneAnswers(failing: "a")) == .failing)
        #expect(DNSEncryption(enabled: true, upstream: "", resolverRunning: false, proxyActive: false, networkDNS: true) == .network)
        #expect(DNSEncryption(enabled: false, upstream: tls, resolverRunning: true, proxyActive: true, networkDNS: true) == .off)
        #expect(DNSEncryption(enabled: true, upstream: "", resolverRunning: true, proxyActive: true) == .off)
    }
}
