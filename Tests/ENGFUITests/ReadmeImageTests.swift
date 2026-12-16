import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("README images") struct ReadmeImageTests {
    private struct Look: Identifiable {
        var title: String
        var style: MenuBarItemStyle
        var change: (inout MenuBarItemState) -> Void = { _ in }
        var id: String { title }
    }

    private static let looks: [(String, [Look])] = [
        ("Icon", [
            Look(title: "eNGF mark", style: MenuBarItemStyle(blockedFlash: .monochrome)),
            Look(title: "Shield", style: MenuBarItemStyle(icon: .shield)),
            Look(title: "Flame", style: MenuBarItemStyle(icon: .flame)),
            Look(title: "Network", style: MenuBarItemStyle(icon: .network)),
            Look(title: "Colored by state", style: MenuBarItemStyle(icon: .shield, colorByState: true)),
            Look(title: "Beside the graph", style: MenuBarItemStyle(graph: .bars, icon: .shield, iconWithValues: true)),
        ]),
        ("Graph", [
            Look(title: "Bars", style: MenuBarItemStyle(graph: .bars)),
            Look(title: "Line", style: MenuBarItemStyle(graph: .line)),
            Look(title: "Meter", style: MenuBarItemStyle(graph: .meter)),
            Look(title: "Monochrome meter", style: MenuBarItemStyle(graph: .meter, graphColor: .monochrome)),
            Look(title: "Combined", style: MenuBarItemStyle(graph: .bars, graphRows: .combined)),
            Look(title: "Monochrome, combined", style: MenuBarItemStyle(graph: .bars, graphColor: .monochrome, graphRows: .combined)),
        ]),
        ("Speed", [
            Look(title: "Stacked", style: MenuBarItemStyle(speed: true)),
            Look(title: "Colored", style: MenuBarItemStyle(speed: true, speedColor: .colored)),
            Look(title: "Download only", style: MenuBarItemStyle(speed: true, speedDirection: .download)),
            Look(title: "Inline", style: MenuBarItemStyle(speed: true, speedLayout: .inline)),
            Look(title: "With meter", style: MenuBarItemStyle(speed: true, graph: .meter, speedColor: .colored)),
            Look(title: "With bars", style: MenuBarItemStyle(speed: true, graph: .bars)),
        ]),
        ("Status", [
            Look(title: "Operating mode", style: MenuBarItemStyle(graph: .meter, mode: true)),
            Look(title: "Silent mode", style: MenuBarItemStyle(graph: .meter, silentMark: .colored)) { $0.mode = .silentAllow },
            Look(title: "Filter off", style: MenuBarItemStyle(graph: .meter, filterOffMark: .colored)) { $0.filtering = false },
            Look(title: "Blocked count", style: MenuBarItemStyle(graph: .meter, blocked: true)) { $0.blocked = 12 },
            Look(title: "Alerts waiting", style: MenuBarItemStyle(graph: .meter, alertBadge: true)) { $0.alerts = 3 },
            Look(title: "Profile", style: MenuBarItemStyle(graph: .meter, profileName: true)) { $0.profile = "Home" },
        ]),
        ("Flash when blocked", [
            Look(title: "Monochrome", style: MenuBarItemStyle(graph: .bars, blockedFlash: .monochrome)) { $0.flashing = true },
            Look(title: "Colored", style: MenuBarItemStyle(graph: .bars, blockedFlash: .colored)) { $0.flashing = true },
            Look(title: "Whole item", style: MenuBarItemStyle(speed: true, graph: .meter, blockedFlash: .colored)) { $0.flashing = true },
        ]),
    ]

    private static func image(_ look: Look) -> NSImage {
        let history = (0..<30).map { i in
            RatePoint(received: [90, 240, 410, 780, 520, 1_300, 960, 1_700, 640, 1_100][i % 10] * 1_000, sent: [12, 30, 22, 64, 41, 18, 52, 24, 70, 33][i % 10] * 1_000)
        }
        var state = MenuBarItemState(history: history, received: 1_700_000, sent: 24_000, mode: .alert, paused: false, locked: false, blocked: 0)
        look.change(&state)
        return MenuBarItemImage.image(style: look.style, state: state) ?? NSImage()
    }

    private struct Gallery: View {
        var body: some View {
            Grid(alignment: .leading, horizontalSpacing: 22, verticalSpacing: 18) {
                ForEach(ReadmeImageTests.looks, id: \.0) { title, looks in
                    GridRow {
                        Text(title).font(.headline).gridColumnAlignment(.trailing)
                        ForEach(looks) { look in
                            VStack(spacing: 5) {
                                Image(nsImage: ReadmeImageTests.image(look)).frame(height: 24)
                                    .padding(.horizontal, 8).padding(.vertical, 2)
                                    .background(.primary.opacity(0.07), in: Capsule())
                                Text(look.title).font(.caption).foregroundStyle(.secondary).fixedSize()
                            }
                        }
                    }
                }
            }
            .padding(26)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))
            .ignoresSafeArea()
        }
    }

    private func app(_ name: String, _ bundle: String, _ path: String) -> AppIdentity {
        AppIdentity(name: name, bundleID: bundle, path: path, signing: .apple)
    }

    private func panelModel() -> AppModel {
        let m = AppModel.preview
        m.status = .active
        m.settings.panelRates = .always
        m.liveOutRate = 24_000; m.liveInRate = 1_700_000
        let apps = [app("App Store", "com.apple.AppStore", "/System/Applications/App Store.app/Contents/MacOS/App Store"),
                    app("Safari", "com.apple.Safari", "/Applications/Safari.app/Contents/MacOS/Safari"),
                    app("Music", "com.apple.Music", "/System/Applications/Music.app/Contents/MacOS/Music"),
                    app("Maps", "com.apple.Maps", "/System/Applications/Maps.app/Contents/MacOS/Maps"),
                    app("Photos", "com.apple.Photos", "/System/Applications/Photos.app/Contents/MacOS/Photos")]
        for i in 0..<30 {
            let moment = Date().addingTimeInterval(Double(i - 29) * 10)
            for (k, app) in apps.enumerated() {
                m.ledger.record(app: app, at: moment, bytesIn: UInt64((i * 7 + k * 3) % 11 + 1) * 90_000 / UInt64(k + 1),
                                bytesOut: UInt64((i * 5 + k) % 7) * 6_000 / UInt64(k + 1))
            }
        }
        for hour in 1..<24 {
            let moment = Date().addingTimeInterval(Double(-hour) * 3_600)
            let busy = [2, 3, 5, 8, 6, 9, 7, 4, 3, 5, 6, 2][hour % 12]
            m.ledger.record(app: apps[hour % 5], at: moment, bytesIn: UInt64(busy) * 42_000_000, bytesOut: UInt64(busy) * 5_100_000)
            m.ledger.record(app: apps[1], at: moment, connections: busy * 61, denied: busy * 17)
        }
        for i in 1...4 { m.handle(.opened(T.flow(apps[1], host: "ads\(i).tracker.example", ip: "203.0.113.\(i)", action: .deny))) }
        m.refreshConnections()
        return m
    }

    private func panel(_ title: String, _ model: AppModel) -> some View {
        VStack(spacing: 12) {
            MenuBarPanel().environment(model)
                .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
                .overlay { RoundedRectangle(cornerRadius: 18, style: .continuous).strokeBorder(.primary.opacity(0.12)) }
                .shadow(color: .black.opacity(0.18), radius: 14, y: 6)
            Text(title).font(.headline)
        }
    }

    @Test func draw() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_README_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        let standard = panelModel(), widgets = panelModel(), editor = panelModel()
        widgets.settings.menuBarWidgets = MenuBarWidgetLayout([
            MenuBarWidget(.traffic, .large), MenuBarWidget(.gauges), MenuBarWidget(.rate, .large), MenuBarWidget(.denied, .large),
            MenuBarWidget(.received, .large), MenuBarWidget(.allowed, .large), MenuBarWidget(.sent), MenuBarWidget(.connections)])
        for section in MenuBarSection.allCases { widgets.settings.menuBarSections.setEnabled(section, section == .figures || section == .recentDenials) }
        editor.isEditingWidgets = true
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(Gallery(), size: CGSize(width: 900, height: 372), appearance: scheme,
                                     to: out.appendingPathComponent("menu-bar-item-\(name).png"))
            let panels = HStack(alignment: .top, spacing: 30) {
                panel("Standard", standard)
                panel("Your own sections and widgets", widgets)
                panel("Widget editor", editor)
            }
            .padding(30)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(Color(nsColor: .underPageBackgroundColor).opacity(0.35))
            .background(Color(nsColor: .windowBackgroundColor))
            .ignoresSafeArea()
            .environment(\.controlActiveState, .key)
            try SnapshotTests.render(panels, size: CGSize(width: MenuBarMetrics.width * 3 + 120, height: MenuBarMetrics.height + 92),
                                     appearance: scheme, to: out.appendingPathComponent("menu-bar-panel-\(name).png"))
        }
    }
}
