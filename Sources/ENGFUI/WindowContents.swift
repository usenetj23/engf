import SwiftUI
import AppKit

public struct MenuBarContent: View {
    public init() {}

    public var body: some View {
        MenuBarPanel()
            .followsAppAppearance()
    }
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
    @State private var sizer = SettingsWindowSizer()

    public init() {}

    public var body: some View {
        SettingsScreen()
            .environment(sizer)
            .builtWhileWindowOpen { [sizer] window in
                window.styleMask.insert(.resizable)
                window.identifier = InputGuard.settingsWindow
                sizer.attach(window)
            }
            .frame(minWidth: 560, idealWidth: 640, maxWidth: .infinity, minHeight: SettingsWindowSizer.minHeight, idealHeight: 640, maxHeight: .infinity)
    }
}
