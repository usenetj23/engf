import SwiftUI
import AppKit

struct SettingsScrollMetrics: Equatable {
    var contentHeight: CGFloat
    var containerHeight: CGFloat
    var insets: CGFloat

    init(contentHeight: CGFloat, containerHeight: CGFloat, insets: CGFloat) {
        self.contentHeight = contentHeight.rounded()
        self.containerHeight = containerHeight.rounded()
        self.insets = insets.rounded()
    }

    init(_ geometry: ScrollGeometry) {
        self.init(contentHeight: geometry.contentSize.height, containerHeight: geometry.containerSize.height,
                  insets: geometry.contentInsets.top + geometry.contentInsets.bottom)
    }

    var shortfall: CGFloat { contentHeight + insets - containerHeight }
}

@Observable
final class SettingsWindowSizer {
    static let minHeight: CGFloat = 420
    static let tolerance: CGFloat = 2
    static let defaultSettleDelay: Duration = .milliseconds(350)

    @ObservationIgnored let settleDelay: Duration

    @ObservationIgnored private(set) weak var window: NSWindow?
    @ObservationIgnored private var waiting: SettingsScrollMetrics?
    @ObservationIgnored private var tab: SettingsTab?
    @ObservationIgnored private var fitsNextReportAtOnce = true
    @ObservationIgnored private var lastFittedHeight: CGFloat?
    @ObservationIgnored private var pending: Task<Void, Never>?

    init(settleDelay: Duration = SettingsWindowSizer.defaultSettleDelay) {
        self.settleDelay = settleDelay
    }

    func settled() async {
        await pending?.value
    }

    func attach(_ window: NSWindow) {
        self.window = window
        if fitsNextReportAtOnce, let waiting, fit(waiting) { fitsNextReportAtOnce = false }
    }

    func select(_ tab: SettingsTab) {
        guard tab != self.tab else { return }
        self.tab = tab
        fitsNextReportAtOnce = true
        waiting = nil
        lastFittedHeight = nil
        pending?.cancel()
    }

    func report(_ metrics: SettingsScrollMetrics, from tab: SettingsTab) {
        guard tab == self.tab, metrics.contentHeight > 0, metrics.containerHeight > 0 else { return }
        pending?.cancel()
        if fitsNextReportAtOnce {
            waiting = metrics
            fitsNextReportAtOnce = !fit(metrics)
            return
        }
        guard userKeptTheFittedHeight else { return }
        let delay = settleDelay
        pending = Task { [weak self] in
            try? await Task.sleep(for: delay)
            guard !Task.isCancelled, let self, self.userKeptTheFittedHeight else { return }
            self.fit(metrics)
        }
    }

    private var userKeptTheFittedHeight: Bool {
        guard let window, let lastFittedHeight else { return false }
        return abs(window.frame.height - lastFittedHeight) < Self.tolerance
    }

    @discardableResult
    private func fit(_ metrics: SettingsScrollMetrics) -> Bool {
        guard let window, let screen = window.screen ?? NSScreen.main else { return false }
        let frame = Self.fittedFrame(window.frame, shortfall: metrics.shortfall, visible: screen.visibleFrame,
                                     minHeight: Self.minimumFrameHeight(of: window))
        if frame != window.frame {
            window.setFrame(frame, display: true, animate: !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion)
        }
        lastFittedHeight = window.frame.height
        return true
    }

    static func minimumFrameHeight(of window: NSWindow) -> CGFloat {
        let content = window.contentView?.frame.height ?? window.frame.height
        return minHeight + max(0, window.frame.height - content)
    }

    static func fittedFrame(_ frame: CGRect, shortfall: CGFloat, visible: CGRect, minHeight: CGFloat) -> CGRect {
        let height = min(max(frame.height + shortfall, minHeight), visible.height)
        guard abs(height - frame.height) >= tolerance else { return frame }
        let rounded = height.rounded()
        var y = frame.maxY - rounded
        if y < visible.minY { y = visible.minY }
        if y + rounded > visible.maxY { y = visible.maxY - rounded }
        return CGRect(x: frame.minX, y: y, width: frame.width, height: rounded)
    }
}
