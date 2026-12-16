import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Menu bar panel sections layout") struct MenuBarSectionLayoutTests {
    private func model(_ sections: [MenuBarSection]) -> AppModel {
        let m = AppModel.preview
        var layout = MenuBarSectionLayout.standard
        for section in MenuBarSection.allCases { layout.setEnabled(section, sections.contains(section)) }
        m.settings.menuBarSections = layout
        return m
    }

    private func size(of model: AppModel) -> CGSize {
        _ = NSApplication.shared
        let host = NSHostingView(rootView: MenuBarPanel().environment(model))
        host.layoutSubtreeIfNeeded()
        return host.fittingSize
    }

    @Test func standardAreaHoldsTheOriginalSections() {
        let standard: [CGFloat] = [MenuBarMetrics.activity, MenuBarMetrics.denied, MenuBarMetrics.tiles, MenuBarMetrics.tile]
        let total: CGFloat = standard.reduce(0, +) + MenuBarMetrics.spacing * 3
        #expect(total == MenuBarMetrics.sectionsArea)
        let expected: CGFloat = 54 + 280 + 40 + 100 + 46 + 30 + 40 + 24
        #expect(MenuBarMetrics.height == expected)
    }

    @Test func sizeIsTheSameForAnyChoice() {
        let choices: [[MenuBarSection]] = [MenuBarSectionLayout.standard.enabled, MenuBarSection.allCases, [.topApps], [.link], [.findings, .blockedToday], []]
        for choice in choices {
            let s = size(of: model(choice))
            #expect(s.width == MenuBarMetrics.width && s.height == MenuBarMetrics.height, "\(choice)")
        }
    }

    @Test func sizeIsTheSameForAnyWidgetsAndWhileEditing() {
        let all = MenuBarWidgetLayout(MenuBarFigure.allCases.map { MenuBarWidget($0, .large) })
        for widgets in [MenuBarWidgetLayout.standard, all, MenuBarWidgetLayout([])] {
            for editing in [false, true] {
                let m = model(MenuBarSectionLayout.standard.enabled)
                m.settings.menuBarWidgets = widgets
                m.isEditingWidgets = editing
                let s = size(of: m)
                #expect(s.width == MenuBarMetrics.width && s.height == MenuBarMetrics.height)
            }
        }
    }

    @Test func widgetData() {
        let a = AppIdentity(name: "A", bundleID: "com.example.a", path: "/A", signing: .apple)
        let b = AppIdentity(name: "B", bundleID: "com.example.b", path: "/B", signing: .apple)
        let c = AppIdentity(name: "C", bundleID: "com.example.c", path: "/C", signing: .apple)
        let traffic = [a, b, c].map { AppTraffic(app: $0, bytesIn: 1, bytesOut: 1) }
        let top = MenuBarWidgetData.topApps(traffic, rates: [a.id: 10, b.id: 300, c.id: 0], limit: 3)
        #expect(top.map(\.app.id) == [b.id, a.id])
        let now = Date()
        let start = Calendar.current.startOfDay(for: now)
        let samples = [TrafficSample(bucketStart: start.addingTimeInterval(-3_600), bytesIn: 0, bytesOut: 0, connections: 5, denied: 4),
                       TrafficSample(bucketStart: start.addingTimeInterval(60), bytesIn: 0, bytesOut: 0, connections: 5, denied: 3)]
        #expect(MenuBarWidgetData.blocked(since: start, in: samples) == 3)
    }

    @Test func snapshots() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        for (name, choice) in [("all", MenuBarSection.allCases), ("one", [MenuBarSection.topApps])] {
            let m = model(choice)
            try SnapshotTests.render(MenuBarPanel().environment(m).padding(), size: CGSize(width: MenuBarMetrics.width + 40, height: MenuBarMetrics.height + 40),
                                     appearance: .aqua, to: out.appendingPathComponent("menubar-sections-\(name).png"))
            let s = size(of: m)
            #expect(s == CGSize(width: MenuBarMetrics.width, height: MenuBarMetrics.height))
        }
    }
}
