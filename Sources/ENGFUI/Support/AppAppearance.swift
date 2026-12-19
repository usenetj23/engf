import AppKit
import SwiftUI
import ENGFCore

public enum AppAppearance {
    static let changed = Notification.Name("io.github.usenetj23.engf.appearanceChanged")

    public static func apply(_ choice: AppearanceChoice) {
        NSApplication.shared.appearance = appearance(for: choice)
        NotificationCenter.default.post(name: changed, object: nil)
    }

    nonisolated static func appearance(for choice: AppearanceChoice) -> NSAppearance? {
        switch choice {
        case .system: nil
        case .light: NSAppearance(named: .aqua)
        case .dark: NSAppearance(named: .darkAqua)
        }
    }

    static func adopt(_ window: NSWindow) {
        let wanted = NSApplication.shared.appearance
        if window.appearance?.name != wanted?.name { window.appearance = wanted }
    }
}

extension View {
    func followsAppAppearance() -> some View { background(AppearanceProbe()) }
}

private struct AppearanceProbe: NSViewRepresentable {
    final class Probe: NSView {
        private var observer: NSObjectProtocol?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let observer { NotificationCenter.default.removeObserver(observer) }
            observer = nil
            guard let window else { return }
            AppAppearance.adopt(window)
            observer = NotificationCenter.default.addObserver(forName: AppAppearance.changed, object: nil, queue: .main) { [weak window] _ in
                MainActor.assumeIsolated { if let window { AppAppearance.adopt(window) } }
            }
        }

        isolated deinit {
            if let observer { NotificationCenter.default.removeObserver(observer) }
        }
    }

    func makeNSView(context: Context) -> Probe { Probe() }
    func updateNSView(_ probe: Probe, context: Context) {}
}
