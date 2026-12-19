import AppKit

enum FullScreen {
    typealias Window = (bounds: CGRect, layer: Int)
    typealias Desktop = (bounds: CGRect, isOnScreen: Bool)

    static var isActive: Bool { openScreens.count < NSScreen.screens.count }

    static var openScreens: [NSScreen] {
        let screens = NSScreen.screens
        guard !NSApp.isActive else { return screens }
        let displays = screens.map(bounds)
        let covered = covered(options: NSApp.currentSystemPresentationOptions, windows: frontmostWindows,
                              displays: displays, menuBarLayer: Int(CGWindowLevelForKey(.mainMenuWindow)))
            + showingFullScreenSpace(desktops: desktopWindows, displays: displays)
        return screens.filter { !covered.contains(bounds($0)) }
    }

    static func showingFullScreenSpace(desktops: [Desktop], displays: [CGRect]) -> [CGRect] {
        displays.filter { display in
            let own = desktops.filter { $0.bounds == display }
            return !own.isEmpty && !own.contains(where: \.isOnScreen)
        }
    }

    static func isFullScreen(_ options: NSApplication.PresentationOptions) -> Bool {
        !options.isDisjoint(with: [.fullScreen, .hideMenuBar])
    }

    static func fills(_ windows: [Window], displays: [CGRect], menuBarLayer: Int) -> Bool {
        windows.contains { $0.layer >= menuBarLayer && displays.contains($0.bounds) }
    }

    static func covered(options: NSApplication.PresentationOptions, windows: [Window], displays: [CGRect],
                        menuBarLayer: Int) -> [CGRect] {
        guard isFullScreen(options) || fills(windows, displays: displays, menuBarLayer: menuBarLayer) else { return [] }
        let filled = displays.filter { display in windows.contains { $0.bounds == display } }
        return filled.isEmpty ? displays : filled
    }

    private static var frontmostWindows: [Window] {
        guard let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier,
              let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[CFString: Any]]
        else { return [] }
        return list.compactMap { info -> Window? in
            guard info[kCGWindowOwnerPID] as? pid_t == pid, let layer = info[kCGWindowLayer] as? Int,
                  let dictionary = info[kCGWindowBounds] as? NSDictionary,
                  let bounds = CGRect(dictionaryRepresentation: dictionary) else { return nil }
            return (bounds, layer)
        }
    }

    private static var desktopWindows: [Desktop] {
        let layer = Int(CGWindowLevelForKey(.desktopIconWindow))
        guard let list = CGWindowListCopyWindowInfo(.optionAll, kCGNullWindowID) as? [[CFString: Any]] else { return [] }
        return list.compactMap { info -> Desktop? in
            guard info[kCGWindowLayer] as? Int == layer, let dictionary = info[kCGWindowBounds] as? NSDictionary,
                  let bounds = CGRect(dictionaryRepresentation: dictionary) else { return nil }
            return (bounds, info[kCGWindowIsOnscreen] as? Bool ?? false)
        }
    }

    static func bounds(_ screen: NSScreen) -> CGRect {
        (screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? CGDirectDisplayID).map(CGDisplayBounds) ?? .null
    }
}
