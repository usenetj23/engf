import SwiftUI
import AppKit
import ENGFCore

extension AppModel {
    public static let mainWindowID = "main"
    public static let ruleEditorWindowID = "rule-editor"

    public func installWindowOpener(_ openWindow: OpenWindowAction) {
        installWindowOpener { openWindow(id: $0) }
    }

    public func installWindowOpener(_ open: @escaping @MainActor (String) -> Void) {
        openWindowByID = open
        windowOpener = {
            NSApp.activate(ignoringOtherApps: true)
            if let window = NSApp.windows.first(where: Self.isMainWindow) {
                if window.isMiniaturized { window.deminiaturize(nil) }
                window.makeKeyAndOrderFront(nil)
            } else {
                open(Self.mainWindowID)
            }
        }
        ruleEditorOpener = {
            NSApp.activate(ignoringOtherApps: true)
            open(Self.ruleEditorWindowID)
        }
    }

    public func installSettingsOpener(_ openSettings: OpenSettingsAction) {
        settingsOpener = { openSettings() }
    }

    public func openWindow(id: String) {
        NSApp.activate(ignoringOtherApps: true)
        if let window = NSApp.windows.first(where: { ($0.identifier?.rawValue ?? "").contains(id) }) {
            if window.isMiniaturized { window.deminiaturize(nil) }
            window.makeKeyAndOrderFront(nil)
            return
        }
        if let openWindowByID { openWindowByID(id) } else { windowOpener?() }
    }

    static func mainWindowLevel(staysOnTop: Bool) -> NSWindow.Level { staysOnTop ? .floating : .normal }

    public func applyKeepOnTop(to windows: [NSWindow]? = nil) {
        let level = Self.mainWindowLevel(staysOnTop: settings.windowStaysOnTop)
        for window in windows ?? NSApp.windows where Self.isMainScene(window) && window.level != level {
            window.level = level
        }
    }

    static func isMainWindow(_ window: NSWindow) -> Bool { isMainScene(window) && window.canBecomeMain }

    private static func isMainScene(_ window: NSWindow) -> Bool { (window.identifier?.rawValue ?? "").contains(mainWindowID) }

    public static let detachedPanelWindowID = "menu-bar-panel"

    func closeDetachedPanel() {
        if let window = detachedPanelWindow(), window.isVisible { window.close() }
    }

    private func detachedPanelWindow() -> NSWindow? {
        NSApp.windows.first { ($0.identifier?.rawValue ?? "").contains(Self.detachedPanelWindowID) }
    }

    public func toggleDetachedPanel() {
        if let window = detachedPanelWindow(), window.isVisible, window.isKeyWindow, NSApp.isActive {
            window.close()
        } else {
            openWindow(id: Self.detachedPanelWindowID)
        }
    }

    public static let capturesWindowID = "captures"
    public static let lanDevicesWindowID = "lan-devices"

    func showCaptures(selecting id: UUID? = nil) {
        if let id { captures.selection = [id] }
        openWindow(id: Self.capturesWindowID)
    }

    func draftCapture(ip: String, port: UInt16) {
        captures.draft = CaptureSpec(hosts: .init(values: ip), ports: .init(values: "\(port)"))
        showCaptures()
    }

    func draftCapture(host: String) {
        captures.draft = CaptureSpec(hosts: .init(values: host))
        showCaptures()
    }

    public func openSettingsWindow() {
        NSApp?.activate(ignoringOtherApps: true)
        settingsOpener?()
    }

    func openSettings(section: String) {
        settingsSectionRequest = section
        openSettingsWindow()
    }
}

public struct MenuBarLabel: View {
    private let model: AppModel
    public init(model: AppModel) { self.model = model }

    public var body: some View {
        MenuBarIcon().environment(model)
    }
}

public struct WindowCommands: Commands {
    private let model: AppModel
    @Environment(\.openWindow) private var openWindow
    @Environment(\.openSettings) private var openSettings

    public init(model: AppModel) { self.model = model }

    public var body: some Commands {
        let _ = installOpener()
        CommandGroup(after: .windowArrangement) {
            Button(tr("Show eNGF")) { model.windowOpener?() }
            Toggle(tr("Keep on Top"), isOn: model.setting(\.windowStaysOnTop))
        }
    }

    private func installOpener() {
        if model.windowOpener == nil { model.installWindowOpener(openWindow) }
        model.installSettingsOpener(openSettings)
    }
}
