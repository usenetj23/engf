import AppKit
import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Menu bar item options") struct MenuBarItemOptionsTests {
    private func state(sent: Double = 0, received: Double = 0, alerts: Int = 0, paused: Bool = false,
                       locked: Bool = false, filtering: Bool = true, profile: String? = nil) -> MenuBarItemState {
        MenuBarItemState(history: [], received: received, sent: sent, mode: .alert, paused: paused, locked: locked,
                         blocked: 0, alerts: alerts, filtering: filtering, profile: profile)
    }

    private func width(_ style: MenuBarItemStyle, _ s: MenuBarItemState) -> CGFloat? {
        MenuBarItemImage.image(style: style, state: s)?.size.width
    }

    @Test func todaysLookIsTheDefaultAndOlderSettingsDecode() throws {
        #expect(MenuBarItemStyle().isPlain)
        let old = #"{"speed":true,"graph":"bars","mode":false,"blocked":true}"#
        let style = try JSONDecoder().decode(MenuBarItemStyle.self, from: Data(old.utf8))
        #expect(style == MenuBarItemStyle(speed: true, graph: .bars, blocked: true))
        let odd = #"{"icon":"rocket","updateSeconds":7}"#
        let fallback = try JSONDecoder().decode(MenuBarItemStyle.self, from: Data(odd.utf8))
        #expect(fallback.icon == .mark && fallback.updateSeconds == 1)
    }

    @Test func newOptionsRoundTrip() throws {
        let style = MenuBarItemStyle(speed: true, icon: .flame, iconWithValues: true, colorByState: true,
                                     speedDirection: .download, speedLayout: .inline, fixedWidth: false,
                                     updateSeconds: 5, alertBadge: true, profileName: true)
        #expect(try JSONDecoder().decode(MenuBarItemStyle.self, from: JSONEncoder().encode(style)) == style)
    }

    @Test func speedRowsFollowDirectionAndLayout() {
        var style = MenuBarItemStyle(speed: true)
        var rows = MenuBarItemText.speedRows(style: style, sent: 1_000, received: 2_000_000)
        #expect(rows.count == 2 && rows.allSatisfy { $0.count == 1 && $0[0].arrow == nil })
        style.speedLayout = .inline
        rows = MenuBarItemText.speedRows(style: style, sent: 1_000, received: 2_000_000)
        #expect(rows.count == 1 && rows[0].map(\.arrow) == ["↑", "↓"])
        style.speedDirection = .download
        rows = MenuBarItemText.speedRows(style: style, sent: 1_000, received: 2_000_000)
        #expect(rows.count == 1 && rows[0].count == 1 && rows[0][0].arrow == "↓")
        let formatted = Formatting.rateParts(2_000_000)
        #expect(rows[0][0].value == formatted.value && rows[0][0].unit == formatted.unit)
    }

    @Test func badgeAndProfileNamesAreShort() {
        #expect(MenuBarItemText.badge(3) == "3")
        #expect(MenuBarItemText.badge(10) == "9+")
        #expect(MenuBarItemText.shortProfile("Home") == "Home")
        #expect(MenuBarItemText.shortProfile("Office network") == "Office …")
        #expect(MenuBarItemText.shortProfile("Office network").count == MenuBarItemText.longestProfile)
    }

    @Test func toneIsChosenByUrgency() {
        #expect(MenuBarTone.of(state()) == .active)
        #expect(MenuBarTone.of(state(filtering: false)) == .filterOff)
        #expect(MenuBarTone.of(state(paused: true)) == .paused)
        #expect(MenuBarTone.of(state(alerts: 2, paused: true)) == .alert)
        #expect(MenuBarTone.of(state(alerts: 2, locked: true)) == .lockdown)
    }

    @Test func fixedWidthKeepsOneWidthAndCompactFollowsTheText() {
        var style = MenuBarItemStyle(speed: true)
        let small = state(sent: 1, received: 1), large = state(sent: 999_000_000, received: 999_000_000)
        #expect(width(style, small) == width(style, large))
        style.fixedWidth = false
        #expect(width(style, small) != width(style, large))
    }

    @Test func inlineIsWiderThanStackedAndBadgeKeepsItsSlot() {
        let s = state(sent: 5_000, received: 5_000)
        let stacked = MenuBarItemStyle(speed: true)
        let inline = MenuBarItemStyle(speed: true, speedLayout: .inline)
        #expect(width(inline, s)! > width(stacked, s)!)
        let badge = MenuBarItemStyle(speed: true, alertBadge: true)
        #expect(width(badge, state(alerts: 0)) == width(badge, state(alerts: 4)))
        var compact = badge
        compact.fixedWidth = false
        #expect(width(compact, state(alerts: 0))! < width(compact, state(alerts: 4))!)
    }

    @Test func updateIntervalGatesTheItemRates() {
        let m = AppModel.preview
        m.settings.menuBarItem.updateSeconds = 5
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4_000, bytesOut: 100))
        m.secondTick(3)
        #expect(m.menuBarInRate == 0)
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4_000, bytesOut: 100))
        m.secondTick(5)
        #expect(m.menuBarInRate > 0)
    }

    @Test func graphAndSamplingDefaultToTodaysLookAndOldSettingsDecodeUnchanged() throws {
        let style = MenuBarItemStyle()
        #expect(style.graphColor == .colored && style.graphScale == .peak && style.graphRows == .split)
        #expect(style.sampling == .lastSecond && style.updateSeconds == 1)
        let old = #"{"speed":true,"graph":"line","updateSeconds":5,"fixedWidth":false}"#
        let decoded = try JSONDecoder().decode(MenuBarItemStyle.self, from: Data(old.utf8))
        #expect(decoded == MenuBarItemStyle(speed: true, graph: .line, fixedWidth: false, updateSeconds: 5))
        let odd = #"{"graphColor":"neon","graphScale":"log","graphRows":3,"sampling":"median","updateSeconds":45}"#
        #expect(try JSONDecoder().decode(MenuBarItemStyle.self, from: Data(odd.utf8)) == MenuBarItemStyle())
        #expect(MenuBarItemStyle(graphColor: .monochrome, graphScale: .average, graphRows: .combined, sampling: .intervalAverage).isPlain)
    }

    @Test(arguments: [10, 30, 60])
    func graphAndSamplingOptionsRoundTrip(seconds: Int) throws {
        let style = MenuBarItemStyle(graph: .bars, updateSeconds: seconds, graphColor: .monochrome, graphScale: .average,
                                     graphRows: .combined, sampling: .intervalAverage)
        #expect(try JSONDecoder().decode(MenuBarItemStyle.self, from: JSONEncoder().encode(style)) == style)
    }

    @Test func peakScaleIsUnchanged() {
        #expect(MenuBarItemImage.heights([0, 50, 100], scale: .peak) == [0, 0.5, 1])
        #expect(MenuBarItemImage.heights([0, 0, 0], scale: .peak) == [0, 0, 0])
        #expect(MenuBarItemImage.heights([], scale: .peak).isEmpty)
    }

    @Test func averageScaleKeepsSteadyTrafficLowAndClipsABurst() {
        let level = MenuBarItemImage.averageLevel
        #expect(MenuBarItemImage.heights([0, 0, 0], scale: .average) == [0, 0, 0])
        #expect(MenuBarItemImage.heights([], scale: .average).isEmpty)
        #expect(MenuBarItemImage.heights(Array(repeating: 5_000, count: 10), scale: .average) == Array(repeating: level, count: 10))
        let burst = MenuBarItemImage.heights(Array(repeating: 1_000, count: 9) + [1_000_000], scale: .average)
        #expect(burst.last == 1)
        #expect(burst.dropLast().allSatisfy { $0 < 0.01 })
        #expect(MenuBarItemImage.heights([-10, 0], scale: .average) == [0, 0])
    }

    @Test func intervalRateAveragesTheTicksAndStartsOver() {
        var interval = IntervalRate()
        #expect(interval.take() == RatePoint(received: 0, sent: 0))
        interval.add(received: 3_000, sent: 300, seconds: 1)
        interval.add(received: 0, sent: 0, seconds: 1)
        interval.add(received: 3_000, sent: 600, seconds: 1)
        #expect(interval.take() == RatePoint(received: 2_000, sent: 300))
        #expect(interval == IntervalRate())
    }

    @Test func intervalAverageFeedsTheSpeedAndTheGraph() {
        let m = AppModel.preview
        m.settings.menuBarItem = MenuBarItemStyle(speed: true, graph: .bars, updateSeconds: 2, sampling: .intervalAverage)
        m.secondTick(2)
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4_000, bytesOut: 400))
        m.secondTick(3)
        let busy = m.liveInRate
        m.secondTick(4)
        #expect(m.liveInRate == 0)
        #expect(m.menuBarInRate > 0 && m.menuBarInRate < busy)
        #expect(m.speedHistory.last?.received == m.menuBarInRate)

        m.settings.menuBarItem.sampling = .lastSecond
        m.handle(TrafficSampleEvent(app: T.slack, at: Date(), bytesIn: 4_000, bytesOut: 400))
        m.secondTick(5)
        m.secondTick(6)
        #expect(m.menuBarInRate == 0)
    }

    @Test(arguments: MenuBarItemStyle.Graph.allCases.filter { $0 != .none })
    func everyGraphCombinationRendersAtOneWidth(graph: MenuBarItemStyle.Graph) throws {
        let history = (0..<30).map { RatePoint(received: Double($0 % 7) * 1_000, sent: Double($0) * 10) }
        let quiet = MenuBarItemState(history: [], received: 0, sent: 0, mode: .alert, paused: false, locked: false, blocked: 0)
        var busy = quiet
        busy.history = history
        let reference = try #require(width(MenuBarItemStyle(graph: graph), quiet))
        for color in MenuBarItemStyle.GraphColor.allCases {
            for scale in MenuBarItemStyle.GraphScale.allCases {
                for rows in MenuBarItemStyle.GraphRows.allCases {
                    for fixed in [true, false] {
                        let style = MenuBarItemStyle(graph: graph, fixedWidth: fixed, graphColor: color, graphScale: scale, graphRows: rows)
                        let image = try #require(MenuBarItemImage.image(style: style, state: busy))
                        #expect(image.size.width == reference && image.size.height <= 22)
                        #expect(image.cgImage(forProposedRect: nil, context: nil, hints: nil) != nil)
                        #expect(width(style, quiet) == reference)
                    }
                }
            }
        }
    }
}
