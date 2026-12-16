import SwiftUI
import AppKit
import ENGFCore

enum MenuBarMetrics {
    static let width: CGFloat = 344
    static let padding: CGFloat = 12
    static let spacing: CGFloat = 8
    static let rowCount = 5

    static let header: CGFloat = 54
    static let cardInset: CGFloat = 10
    static let chart: CGFloat = 96
    static let chartAxis: CGFloat = 16
    static let chartRates: CGFloat = 16
    static let activeRow: CGFloat = 28
    static var activity: CGFloat { cardInset * 2 + chart + chartAxis + spacing + CGFloat(rowCount) * activeRow }
    static let denied: CGFloat = 40
    static let tile: CGFloat = 46
    static var tiles: CGFloat { tile * 2 + spacing }
    static let footer: CGFloat = 30

    static var sectionsArea: CGFloat {
        let standard = [activity, denied, tiles, tile]
        return standard.reduce(0, +) + spacing * CGFloat(standard.count - 1)
    }
    static let topAppRows = 3
    static var topApps: CGFloat { cardInset * 2 + 16 + CGFloat(topAppRows) * activeRow }
    static let findingRow: CGFloat = 36
    static let findingRows = 2
    static var findings: CGFloat { cardInset * 2 + 16 + CGFloat(findingRows) * findingRow }
    static let line: CGFloat = 40

    static var contentHeight: CGFloat {
        let parts = [header, sectionsArea, footer]
        return parts.reduce(0, +) + spacing * CGFloat(parts.count - 1)
    }
    static var height: CGFloat { contentHeight + padding * 2 }
}

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    var isDetached = false

    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            if model.revertWindow != nil { MenuBarRevertStrip() } else { MenuBarHeader() }
            if model.isEditingWidgets && !model.isSettingsLocked {
                MenuBarWidgetEditor()
                Button { model.isEditingWidgets = false } label: { Text("Done").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent)
                    .frame(height: MenuBarMetrics.footer)
            } else {
                MenuBarSectionArea()
                MenuBarFooter(isDetached: isDetached)
            }
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height, alignment: .top)
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.9))
        .onAppear { if !isDetached { model.closeDetachedPanel() } }
    }
}

public struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model: AppModel?

    public init() {}

    private var isPaused: Bool { model.map { $0.pause != nil && $0.status.isFiltering } ?? false }

    public var body: some View {
        if let model, let image = image(model) {
            Image(nsImage: image).accessibilityLabel(image.accessibilityDescription ?? "eNGF")
        } else if model?.isLockdownEnforced == true {
            Image(systemName: "lock.fill").accessibilityLabel("eNGF, lockdown is on")
        } else {
            Image(nsImage: Self.mark(paused: isPaused))
                .accessibilityLabel(isPaused ? "eNGF, protection paused" : "eNGF")
        }
    }

    private func image(_ model: AppModel) -> NSImage? {
        let style = model.settings.menuBarItem
        guard !style.isPlain else { return nil }
        let state = MenuBarItemState(history: model.speedHistory, received: model.menuBarInRate, sent: model.menuBarOutRate,
                                     mode: model.mode, paused: isPaused, locked: model.isLockdownEnforced,
                                     blocked: style.blocked ? model.deniedCount(last: 300) : 0,
                                     alerts: model.pendingAlerts.count, filtering: model.status.isFiltering,
                                     profile: style.profileName ? model.activeProfile?.name : nil,
                                     flashing: model.isBlockedFlashing)
        return MenuBarItemImage.image(style: style, state: state)
    }

    private static func mark(paused: Bool) -> NSImage {
        guard paused else { return ENGFMark.menuBarImage(height: 15) }
        let height: CGFloat = 15
        let size = NSSize(width: height * ENGFMark.viewBox.width / ENGFMark.viewBox.height, height: height)
        let image = NSImage(size: size, flipped: true) { rect in
            guard let ctx = NSGraphicsContext.current?.cgContext else { return false }
            ctx.setStrokeColor(NSColor.black.withAlphaComponent(0.4).cgColor)
            ctx.setLineWidth(ENGFMark.strokeWidth * height / ENGFMark.viewBox.height)
            ctx.setLineJoin(.round)
            ctx.addPath(ENGFMark().path(in: rect).cgPath)
            ctx.strokePath()
            return true
        }
        image.isTemplate = true
        image.accessibilityDescription = "eNGF, protection paused"
        return image
    }
}

#Preview("Menu bar panel") { MenuBarPanel().environment(AppModel.preview) }
