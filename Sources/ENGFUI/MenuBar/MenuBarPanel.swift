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
    static let activeRow: CGFloat = 28
    static var activity: CGFloat { cardInset * 2 + chart + chartAxis + spacing + CGFloat(rowCount) * activeRow }
    static let denied: CGFloat = 40
    static let tile: CGFloat = 46
    static var tiles: CGFloat { tile * 2 + spacing }
    static let footer: CGFloat = 30

    static var contentHeight: CGFloat {
        let sections = [header, activity, denied, tiles, tile, footer]
        return sections.reduce(0, +) + spacing * CGFloat(sections.count - 1)
    }
    static var height: CGFloat { contentHeight + padding * 2 }
}

struct MenuBarPanel: View {
    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            MenuBarHeader()
            MenuBarActivityCard()
            MenuBarRecentlyDenied()
            MenuBarTiles()
            MenuBarSwitches()
            MenuBarFooter()
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height, alignment: .top)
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
        let state = MenuBarItemState(history: model.speedHistory, received: model.liveInRate, sent: model.liveOutRate,
                                     mode: model.mode, paused: isPaused, locked: model.isLockdownEnforced,
                                     blocked: style.blocked ? model.deniedCount(last: 300) : 0)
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
