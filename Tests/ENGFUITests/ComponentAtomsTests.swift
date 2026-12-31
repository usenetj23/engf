import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Components and theme") struct ComponentAtomsTests {
    @Test func quitMessageSaysWhatStops() {
        func message(_ status: FilterStatus, _ enabled: Bool, _ mode: OperatingMode, _ alerts: Bool) -> String {
            AppModel.quitMessage(status: status, filterEnabled: enabled, mode: mode, showAlerts: alerts, blocksWhenClosed: false)
        }
        #expect(message(.monitoringOnly, true, .alert, true) == "eNGF stops showing connections until it opens again.")
        #expect(message(.active, false, .silentDeny, true) == "eNGF stops showing connections until it opens again.")
        #expect(message(.active, true, .alert, true).hasPrefix("Rules keep applying, but connections that would show an alert"))
        #expect(message(.active, true, .alert, false) == "Rules keep applying while eNGF is closed.")
        #expect(message(.active, true, .silentAllow, true) == "Rules keep applying while eNGF is closed.")
        #expect(message(.active, true, .silentDeny, false) == "Rules and Silent Deny keep applying while eNGF is closed.")
    }

    @Test func iconLookupFindsTheEnclosingApp() {
        #expect(AppIconCache.enclosingBundle(of: "/Applications/Safari.app/Contents/MacOS/Safari") == "/Applications/Safari.app")
        #expect(AppIconCache.enclosingBundle(of: "/Applications/Xcode.app/Contents/Developer/Tools/x.app/run") == "/Applications/Xcode.app")
        #expect(AppIconCache.enclosingBundle(of: "/usr/bin/curl") == nil)
        #expect(AppIconCache.icon(bundleID: nil, path: nil) == nil)
        #expect(AppIconCache.icon(bundleID: nil, path: "/nonexistent/Gone.app/Contents/MacOS/Gone") == nil)
    }

    @Test func badgeTitles() {
        #expect(RuleBadge(.allowed).title == "Allowed")
        #expect(RuleBadge(.denied).title == "Denied")
        #expect(RuleBadge(.mixed).title == "Mixed")
        #expect(RuleBadge(.wouldDeny).title == "Would be denied")
        #expect(RuleBadge(action: .deny).title == "Denied")
        #expect(RuleBadge(action: .allow).title == "Allowed")
    }

    @Test func hexColours() throws {
        let rgb = try #require(NSColor(Color(hex: "#FF8000")).usingColorSpace(.sRGB))
        #expect(abs(rgb.redComponent - 1) < 0.001 && abs(rgb.greenComponent - 128.0 / 255) < 0.001 && rgb.blueComponent < 0.001)
        let bare = try #require(NSColor(Color(hex: " 0000ff ")).usingColorSpace(.sRGB))
        #expect(bare.blueComponent > 0.999 && bare.redComponent < 0.001)
        #expect(Color(hex: "#12345") == .gray)
        #expect(Color(hex: "zzzzzz") == .gray)
        #expect(Color(hex: "##123456") == .gray)
    }

    @Test func spacingAndRadii() {
        #expect([Theme.Spacing.xxs, Theme.Spacing.xs, Theme.Spacing.s, Theme.Spacing.m] == [2, 4, 8, 12])
        #expect([Theme.Spacing.l, Theme.Spacing.xl, Theme.Spacing.xxl, Theme.Spacing.screen, Theme.Spacing.row] == [16, 24, 32, 16, 6])
        #expect([Theme.Radius.card, Theme.Radius.small, Theme.Radius.panel, Theme.Radius.floating] == [14, 8, 16, 22])
        #expect([Theme.Radius.stat, Theme.Radius.control, Theme.Radius.inset, Theme.Radius.tile] == [10, 10, 12, 0.24])
    }

    @Test func markFitsAndCentres() {
        let tall = ENGFMark().path(in: CGRect(x: 0, y: 0, width: 90, height: 100)).boundingRect
        #expect(abs(tall.minX - 5) < 0.01 && abs(tall.minY - 5) < 0.01 && abs(tall.maxX - 85) < 0.01 && abs(tall.maxY - 95) < 0.5)
        let wide = ENGFMark().path(in: CGRect(x: 10, y: 0, width: 400, height: 200)).boundingRect
        #expect(abs(wide.minY - 10) < 0.01 && abs(wide.minX - (10 + 110 + 10)) < 0.01)
        #expect(ENGFMark.lineWidth(forHeight: 50) == 4 && ENGFMark.width(forHeight: 100) == 90)
        let image = ENGFMark.menuBarImage(height: 16)
        #expect(image.isTemplate && image.size == NSSize(width: 14.4, height: 16))
    }

    @Test func flagKeysAndMissingFlags() {
        #expect(CountryFlagLibrary.key(for: "Pl") == "pl")
        #expect(CountryFlagLibrary.key(for: "É1") == nil && CountryFlagLibrary.key(for: "ÄÖ") == nil)
        #expect(CountryFlagLibrary.empty.image(for: "us") == nil)
        #expect(CountryFlagLibrary(url: URL(fileURLWithPath: "/nonexistent/flags.json")).image(for: "de") == nil)
    }
}
