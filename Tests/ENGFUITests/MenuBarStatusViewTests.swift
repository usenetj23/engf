import AppKit
import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Menu bar status views") struct MenuBarStatusViewTests {
    private func state(sent: Double = 0, received: Double = 0, mode: OperatingMode = .alert, filtering: Bool = true,
                       flashing: Bool = false) -> MenuBarItemState {
        var s = MenuBarItemState(history: [], received: received, sent: sent, mode: mode, paused: false, locked: false, blocked: 0)
        s.filtering = filtering; s.flashing = flashing
        return s
    }

    private func image(_ style: MenuBarItemStyle, _ s: MenuBarItemState) throws -> NSImage {
        try #require(MenuBarItemImage.image(style: style, state: s))
    }

    private func pixels(_ image: NSImage, _ name: NSAppearance.Name) throws -> NSBitmapImageRep {
        let rep = try #require(NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(image.size.width), pixelsHigh: Int(image.size.height),
                                                bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
                                                colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        let context = try #require(NSGraphicsContext(bitmapImageRep: rep))
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        try #require(NSAppearance(named: name)).performAsCurrentDrawingAppearance {
            image.draw(in: NSRect(origin: .zero, size: image.size))
        }
        NSGraphicsContext.restoreGraphicsState()
        return rep
    }

    @Test func newPartsAreOffByDefaultAndRoundTrip() throws {
        let plain = MenuBarItemStyle()
        #expect(plain.speedColor == .monochrome && plain.blockedFlash == .off && plain.silentMark == .off && plain.filterOffMark == .off)
        let style = MenuBarItemStyle(speed: true, graph: .meter, speedColor: .colored, blockedFlash: .colored, silentMark: .monochrome, filterOffMark: .colored)
        #expect(try JSONDecoder().decode(MenuBarItemStyle.self, from: JSONEncoder().encode(style)) == style)
        #expect(MenuBarItemStyle(speedColor: .colored).isPlain)
        #expect(!MenuBarItemStyle(filterOffMark: .colored).isPlain)
        var settings = AppSettings()
        #expect(settings.panelRates == .never && settings.monitorActivityStyle == .chart)
        settings.panelRates = .automatic; settings.monitorActivityStyle = .meter
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(decoded.panelRates == .automatic && decoded.monitorActivityStyle == .meter)
    }

    @Test func meterLightsTwoSegmentsPerFactorOfTen() {
        let levels = [0, 0.5, 1, 999, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 40_000_000, 1e12].map(MenuBarItemImage.meterLevel)
        #expect(levels == [0, 0, 1, 1, 1, 3, 5, 7, 9, 10, 10])
    }

    @Test func fiveMinutesSumsHalfMinutesAndDropsOlderTraffic() {
        let now = Date(timeIntervalSince1970: 3_000_020)
        func sample(_ ago: TimeInterval, _ bytes: UInt64) -> TrafficSample {
            TrafficSample(bucketStart: now.addingTimeInterval(-ago), bytesIn: bytes, bytesOut: bytes * 2)
        }
        let points = MenuBarItemImage.fiveMinutes([sample(0, 300), sample(10, 300), sample(30, 900), sample(400, 5_000)], now: now)
        #expect(points.count == MenuBarItemImage.barCount)
        #expect(points.last == RatePoint(received: 20, sent: 40))
        #expect(points[points.count - 2] == RatePoint(received: 30, sent: 60))
        #expect(points.dropLast(2).allSatisfy { $0 == RatePoint(received: 0, sent: 0) })
    }

    @Test func marksShowOnlyWhenThereIsSomethingToReport() throws {
        let silent = MenuBarItemStyle(silentMark: .colored), off = MenuBarItemStyle(filterOffMark: .monochrome)
        #expect(try image(silent, state(mode: .silentDeny)).size.width > image(silent, state()).size.width)
        #expect(try image(off, state(filtering: false)).size.width > image(off, state()).size.width)
        #expect(MenuBarItemImage.accessibilityText(style: off, state: state(filtering: false)).contains("network filter is off"))
        var stalled = state(filtering: false)
        stalled.stalled = true
        stalled.monitoring = true
        for style in [off, MenuBarItemStyle(speed: true)] {
            let text = MenuBarItemImage.accessibilityText(style: style, state: stalled)
            #expect(text.contains("not filtering, monitoring only") && !text.contains("network filter is off"))
        }
        stalled.monitoring = false
        let bare = MenuBarItemImage.accessibilityText(style: off, state: stalled)
        #expect(bare.contains("not filtering") && !bare.contains("monitoring"))
        let both = MenuBarItemStyle(mode: true, silentMark: .colored)
        #expect(try image(both, state(mode: .silentDeny)).size.width == image(both, state()).size.width)
    }

    @Test func flashFillsTheItemAndKeepsItsWidth() throws {
        let style = MenuBarItemStyle(graph: .meter, blockedFlash: .colored)
        let calm = try image(style, state()), lit = try image(style, state(flashing: true))
        #expect(calm.size == lit.size)
        let color = try #require(try pixels(lit, .darkAqua).colorAt(x: 1, y: 11))
        #expect(color.alphaComponent > 0.95 && color.redComponent > 0.8 && color.greenComponent < 0.5)
        #expect(try #require(try pixels(calm, .darkAqua).colorAt(x: 1, y: 11)).alphaComponent < 0.05)
    }

    @Test(arguments: [NSAppearance.Name.aqua, .darkAqua])
    func emptyTrackIsAFaintShareOfTheTextColor(name: NSAppearance.Name) throws {
        for graph in [MenuBarItemStyle.Graph.bars, .meter] {
            let color = try #require(try pixels(image(MenuBarItemStyle(graph: graph), state()), name).colorAt(x: 0, y: 5))
            #expect(color.alphaComponent > 0.1 && color.alphaComponent < 0.35)
            #expect(name == .darkAqua ? color.redComponent > 0.8 : color.redComponent < 0.2)
        }
    }

    @Test func aBlockFlashesForOneTickAndContinuousBlocksAlternate() {
        let m = AppModel.preview
        func block(_ n: Int) { m.handle(.opened(T.flow(T.slack, host: "a\(n).example", ip: "203.0.113.\(n)", action: .deny))) }
        block(1); m.secondTick(1)
        #expect(!m.isBlockedFlashing)
        m.settings.menuBarItem.blockedFlash = .colored
        block(2); m.secondTick(2)
        #expect(m.isBlockedFlashing)
        block(3); m.secondTick(3)
        #expect(!m.isBlockedFlashing)
        block(4); m.secondTick(4)
        #expect(m.isBlockedFlashing)
        m.secondTick(5)
        #expect(!m.isBlockedFlashing)
    }

    @Test func panelRatesFollowTheItemWhenAutomatic() {
        #expect(PanelRates.automatic.isShown(itemShowsSpeed: false) && !PanelRates.automatic.isShown(itemShowsSpeed: true))
        #expect(PanelRates.always.isShown(itemShowsSpeed: true) && !PanelRates.never.isShown(itemShowsSpeed: false))
    }

    @Test func renderItems() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let history = (0..<30).map { RatePoint(received: Double(($0 * 7) % 11) * 1_000, sent: Double(($0 * 5) % 7) * 100) }
        func make(_ style: MenuBarItemStyle, _ change: (inout MenuBarItemState) -> Void = { _ in }) throws -> NSImage {
            var s = state(sent: 24_000, received: 1_700_000); s.history = history
            change(&s)
            return try image(style, s)
        }
        let images = [
            try make(MenuBarItemStyle(speed: true, graph: .bars)),
            try make(MenuBarItemStyle(speed: true, graph: .meter, speedColor: .colored)),
            try make(MenuBarItemStyle(speed: true, graph: .meter, graphColor: .monochrome)),
            try make(MenuBarItemStyle(graph: .fiveMinutes, graphColor: .monochrome, graphRows: .combined)),
            try make(MenuBarItemStyle(graph: .bars, blockedFlash: .monochrome)) { $0.flashing = true },
            try make(MenuBarItemStyle(graph: .bars, blockedFlash: .colored)) { $0.flashing = true },
            try make(MenuBarItemStyle(graph: .meter, silentMark: .monochrome)) { $0.mode = .silentAllow },
            try make(MenuBarItemStyle(graph: .meter, silentMark: .colored)) { $0.mode = .silentAllow },
            try make(MenuBarItemStyle(graph: .meter, filterOffMark: .monochrome)) { $0.filtering = false },
            try make(MenuBarItemStyle(graph: .meter, filterOffMark: .colored)) { $0.filtering = false },
        ]
        let scale: CGFloat = 3, gap: CGFloat = 14
        let width = images.reduce(gap) { $0 + $1.size.width + gap }
        let rep = try #require(NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: Int(width * scale), pixelsHigh: Int(64 * scale), bitsPerSample: 8,
                                                samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0))
        rep.size = NSSize(width: width, height: 64)
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        for (row, name) in [NSAppearance.Name.aqua, .darkAqua].enumerated() {
            NSAppearance(named: name)?.performAsCurrentDrawingAppearance {
                NSColor(white: row == 0 ? 0.9 : 0.25, alpha: 1).setFill()
                NSRect(x: 0, y: CGFloat(row) * 32, width: width, height: 32).fill()
                var x = gap
                for image in images {
                    image.draw(in: NSRect(x: x, y: CGFloat(row) * 32 + 5, width: image.size.width, height: image.size.height))
                    x += image.size.width + gap
                }
            }
        }
        NSGraphicsContext.restoreGraphicsState()
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let m = T.model()
        m.settings.panelRates = .always
        m.status = .active
        m.settings.settingsEditingProtected = true
        m.ledger.record(app: T.slack, at: Date().addingTimeInterval(-100), bytesIn: 49_000_000, bytesOut: 57_000_000)
        m.liveInRate = 1_700_000; m.liveOutRate = 24_000
        for i in 0..<30 {
            m.ledger.record(app: i % 3 == 0 ? T.slack : T.browser, at: Date().addingTimeInterval(Double(i - 29) * 10),
                            bytesIn: UInt64((i * 7) % 11) * 300_000, bytesOut: UInt64((i * 5) % 7) * 9_000)
        }
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(MenuBarPanel().environment(m), size: CGSize(width: MenuBarMetrics.width, height: MenuBarMetrics.height),
                                     appearance: scheme, to: URL(fileURLWithPath: dir).appendingPathComponent("menubar-traffic-\(name).png"))
            m.isEditingWidgets = true
            try SnapshotTests.render(MenuBarPanel().environment(m), size: CGSize(width: MenuBarMetrics.width, height: MenuBarMetrics.height),
                                     appearance: scheme, to: URL(fileURLWithPath: dir).appendingPathComponent("menubar-editor-\(name).png"))
            m.isEditingWidgets = false
            let chosen = m.settings
            m.settings.menuBarWidgets = MenuBarWidgetLayout([MenuBarWidget(.traffic, .large), MenuBarWidget(.gauges), MenuBarWidget(.rate, .large),
                                                             MenuBarWidget(.received, .large), MenuBarWidget(.denied, .large), MenuBarWidget(.rate)])
            for section in MenuBarSection.allCases { m.settings.menuBarSections.setEnabled(section, section == .figures) }
            try SnapshotTests.render(MenuBarPanel().environment(m), size: CGSize(width: MenuBarMetrics.width, height: MenuBarMetrics.height),
                                     appearance: scheme, to: URL(fileURLWithPath: dir).appendingPathComponent("menubar-widgets-\(name).png"))
            m.settings = chosen
        }
        try rep.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: dir).appendingPathComponent("menubar-items.png"))
    }
}
