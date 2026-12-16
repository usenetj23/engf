import SwiftUI
import AppKit
import os

public struct MenuBarContent: View {
    public init() {}
    public var body: some View { MenuBarPanel() }
}

public struct DetachedPanelContent: View {
    public init() {}
    public var body: some View {
        MenuBarPanel(isDetached: true)
            .builtWhileWindowOpen()
            .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height)
    }
}

public struct SettingsContent: View {
    public init() {}
    public var body: some View {
        SettingsScreen()
            .builtWhileWindowOpen { window in
                window.styleMask.insert(.resizable)
                window.identifier = InputGuard.settingsWindow
            }
            .frame(minWidth: 560, idealWidth: 640, maxWidth: .infinity, minHeight: 420, idealHeight: 640, maxHeight: .infinity)
    }
}

public extension View {
    func builtWhileWindowOpen(configure: @escaping (NSWindow) -> Void = { _ in }) -> some View {
        WhileWindowOpen(content: self, configure: configure)
    }
}

private struct WhileWindowOpen<Content: View>: View {
    let content: Content
    let configure: (NSWindow) -> Void
    @State private var isClosed = false

    var body: some View {
        Group {
            if isClosed { Color.clear } else { content }
        }
        .background(WindowOpenProbe(isClosed: $isClosed, configure: configure))
    }
}

private struct WindowOpenProbe: NSViewRepresentable {
    @Binding var isClosed: Bool
    let configure: (NSWindow) -> Void

    final class Probe: NSView {
        var onChange: (Bool) -> Void = { _ in }
        var configure: (NSWindow) -> Void = { _ in }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            // swiftlint:disable:next notification_center_detachment
            NotificationCenter.default.removeObserver(self)
            guard let window else { return }
            configure(window)
            let center = NotificationCenter.default
            center.addObserver(self, selector: #selector(windowClosed), name: NSWindow.willCloseNotification, object: window)
            center.addObserver(self, selector: #selector(windowShown), name: NSWindow.didBecomeKeyNotification, object: window)
            center.addObserver(self, selector: #selector(occlusionChanged), name: NSWindow.didChangeOcclusionStateNotification, object: window)
        }

        private static let log = Logger(subsystem: "io.github.usenetj23.engf.app", category: "windows")

        @objc private func windowClosed() {
            Self.log.info("closed: \(self.window?.title ?? "", privacy: .public)")
            onChange(true)
        }
        @objc private func windowShown() {
            Self.log.info("key: \(self.window?.title ?? "", privacy: .public)")
            onChange(false)
        }
        @objc private func occlusionChanged() {
            guard let window, window.isVisible, window.occlusionState.contains(.visible) else { return }
            Self.log.info("visible: \(window.title, privacy: .public)")
            onChange(false)
        }
    }

    func makeNSView(context: Context) -> Probe {
        let probe = Probe()
        probe.configure = configure
        return probe
    }

    func updateNSView(_ probe: Probe, context: Context) {
        probe.onChange = { closed in if isClosed != closed { isClosed = closed } }
    }
}
