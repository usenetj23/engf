import SwiftUI
import AppKit

public struct MenuBarContent: View {
    public init() {}
    public var body: some View { MenuBarPanel() }
}

public struct SettingsContent: View {
    @State private var isClosed = false

    public init() {}
    public var body: some View {
        Group {
            if isClosed { Color.clear } else { SettingsScreen() }
        }
        .frame(minWidth: 560, idealWidth: 640, maxWidth: .infinity, minHeight: 420, idealHeight: 640, maxHeight: .infinity)
        .background(SettingsWindowProbe(isClosed: $isClosed))
    }
}

private struct SettingsWindowProbe: NSViewRepresentable {
    @Binding var isClosed: Bool

    final class Probe: NSView {
        var onChange: (Bool) -> Void = { _ in }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            NotificationCenter.default.removeObserver(self)
            guard let window else { return }
            window.styleMask.insert(.resizable)
            NotificationCenter.default.addObserver(self, selector: #selector(windowClosed), name: NSWindow.willCloseNotification, object: window)
            NotificationCenter.default.addObserver(self, selector: #selector(windowShown), name: NSWindow.didBecomeKeyNotification, object: window)
        }

        @objc private func windowClosed() { onChange(true) }
        @objc private func windowShown() { onChange(false) }
    }

    func makeNSView(context: Context) -> Probe { Probe() }
    func updateNSView(_ probe: Probe, context: Context) {
        probe.onChange = { isClosed = $0 }
    }
}
