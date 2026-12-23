import SwiftUI
import AppKit

struct AlertBubbleView: View {
    @Environment(AppModel.self) private var model

    nonisolated static func title(waiting count: Int) -> String { count == 1 ? "1 alert waiting" : "\(count) alerts waiting" }

    var body: some View {
        Button { model.showPendingAlerts() } label: {
            HStack(spacing: Theme.Spacing.panel) {
                ENGFAppIcon(size: 28)
                Text(Self.title(waiting: model.pendingAlerts.count))
                    .font(.callout.weight(.semibold)).tabularNumbers()
                Image(systemName: "chevron.up").font(.caption.weight(.bold)).foregroundStyle(.secondary).accessibilityHidden(true)
            }
            .padding(.horizontal, 14).padding(.vertical, 10)
            .background(Color(nsColor: .windowBackgroundColor).opacity(ConnectionAlertView.backgroundOpacity), in: Capsule())
            .floatingGlass(cornerRadius: 24)
            .overlay(Capsule().strokeBorder(Theme.attention.opacity(0.7), lineWidth: 1.5))
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .help("Show the waiting alerts")
        .contextMenu {
            ForEach(model.pendingAlerts.prefix(20)) { alert in
                Button("\(alert.app.name) → \(alert.endpoint.serverTitle)") { model.showAlert(alert.id) }
            }
        }
        .padding(Theme.Spacing.xs)
        .fixedSize()
    }
}

@MainActor
final class AlertBubblePanel {
    private var panel: NSPanel?
    private let model: AppModel
    private var following: Task<Void, Never>?
    private var isPlacing = false
    private var inset = CGSize(width: 12, height: 12)
    private static let followInterval = Duration.milliseconds(400)
    var screens: [NSScreen] = NSScreen.screens

    init(model: AppModel) { self.model = model }

    func setShown(_ shown: Bool) {
        guard shown else {
            following?.cancel()
            following = nil
            panel?.orderOut(nil)
            return
        }
        let p = panel ?? make()
        guard !p.isVisible else { return }
        follow()
        p.orderFrontRegardless()
        following = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.followInterval)
                self?.follow()
            }
        }
    }

    private func follow() {
        guard let panel, NSEvent.pressedMouseButtons == 0 else { return }
        let pointer = NSEvent.mouseLocation
        let open = screens.isEmpty ? NSScreen.screens : screens
        guard let screen = open.first(where: { NSMouseInRect(pointer, $0.frame, false) }) ?? open.first ?? NSScreen.main else { return }
        let origin = Self.origin(size: panel.frame.size, in: screen.visibleFrame, inset: inset)
        guard origin != panel.frame.origin else { return }
        isPlacing = true
        defer { isPlacing = false }
        panel.setFrameOrigin(origin)
    }

    nonisolated static func origin(size: NSSize, in visible: NSRect, inset: CGSize) -> NSPoint {
        let x = visible.maxX - size.width - inset.width, y = visible.minY + inset.height
        return NSPoint(x: min(max(x, visible.minX), visible.maxX - size.width), y: min(max(y, visible.minY), visible.maxY - size.height))
    }

    private func userMoved() {
        guard !isPlacing, let panel, let visible = panel.screen?.visibleFrame else { return }
        inset = CGSize(width: visible.maxX - panel.frame.maxX, height: panel.frame.minY - visible.minY)
    }

    private func make() -> NSPanel {
        let host = NSHostingView(rootView: AlertBubbleView().followsAppAppearance().environment(model))
        let size = NSSize(width: 260, height: 60)
        let p = NSPanel(contentRect: NSRect(origin: .zero, size: size), styleMask: [.borderless, .nonactivatingPanel],
                        backing: .buffered, defer: true)
        p.contentView = host
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = false
        p.isFloatingPanel = true
        p.level = .modalPanel
        p.hidesOnDeactivate = false
        p.isReleasedWhenClosed = false
        p.becomesKeyOnlyIfNeeded = true
        p.isMovableByWindowBackground = true
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        p.setAccessibilityLabel("eNGF waiting alerts")
        // swiftlint:disable:next discarded_notification_center_observer
        NotificationCenter.default.addObserver(forName: NSWindow.didMoveNotification, object: p, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.userMoved() }
        }
        panel = p
        return p
    }
}
