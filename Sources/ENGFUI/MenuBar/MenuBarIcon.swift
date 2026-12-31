import SwiftUI
import AppKit
import ENGFCore

public struct MenuBarIcon: View {
    @Environment(AppModel.self) private var model: AppModel?

    public init() {}

    public var body: some View {
        switch MenuBarIconLook(model: model) {
        case .composed(let image):
            Image(nsImage: image).accessibilityLabel(image.accessibilityDescription ?? "eNGF")
        case .lockdown:
            Image(systemName: "lock.fill").accessibilityLabel(tr("eNGF, lockdown is on"))
        case .mark(let faded, let label):
            Image(nsImage: faded ? MenuBarMarkImage.faded : ENGFMark.menuBarImage(height: MenuBarMarkImage.height))
                .accessibilityLabel(label)
        }
    }
}

enum MenuBarIconLook {
    case composed(NSImage)
    case lockdown
    case mark(faded: Bool, label: String)

    init(model: AppModel?) {
        guard let model else {
            self = .mark(faded: false, label: Self.markLabel(paused: false, stalled: false, monitoringOnly: false))
            return
        }
        let paused = model.pause != nil && model.status.isFiltering
        let stalled = model.isFilterStalled
        if let image = Self.composedImage(model, paused: paused, stalled: stalled) {
            self = .composed(image)
        } else if model.isLockdownEnforced {
            self = .lockdown
        } else {
            self = .mark(faded: paused || stalled,
                         label: Self.markLabel(paused: paused, stalled: stalled, monitoringOnly: model.status == .monitoringOnly))
        }
    }

    nonisolated static func markLabel(paused: Bool, stalled: Bool, monitoringOnly: Bool) -> String {
        if stalled { return monitoringOnly ? tr("eNGF, not filtering, monitoring only") : tr("eNGF, not filtering") }
        return paused ? tr("eNGF, protection paused") : "eNGF"
    }

    private static func composedImage(_ model: AppModel, paused: Bool, stalled: Bool) -> NSImage? {
        let style = model.settings.menuBarItem
        if style.isPlain { return nil }
        let state = MenuBarItemState(history: model.speedHistory, received: model.menuBarInRate, sent: model.menuBarOutRate,
                                     mode: model.mode, paused: paused, locked: model.isLockdownEnforced,
                                     blocked: style.blocked ? model.deniedCount(last: 300) : 0,
                                     alerts: model.pendingAlerts.count, filtering: model.status.isFiltering, stalled: stalled,
                                     monitoring: model.status == .monitoringOnly,
                                     profile: style.profileName ? model.activeProfile?.title : nil,
                                     flashing: model.isBlockedFlashing)
        return MenuBarItemImage.image(style: style, state: state)
    }
}

enum MenuBarMarkImage {
    static let height: CGFloat = 15
    private static let strength: CGFloat = 0.4

    static let faded: NSImage = {
        let box = ENGFMark.viewBox
        let canvas = NSSize(width: height * box.width / box.height, height: height)
        let picture = NSImage(size: canvas, flipped: true) { bounds in
            let outline = NSBezierPath(cgPath: ENGFMark().path(in: bounds).cgPath)
            outline.lineWidth = ENGFMark.strokeWidth * height / box.height
            outline.lineJoinStyle = .round
            NSColor.black.withAlphaComponent(strength).setStroke()
            outline.stroke()
            return true
        }
        picture.isTemplate = true
        return picture
    }()
}
