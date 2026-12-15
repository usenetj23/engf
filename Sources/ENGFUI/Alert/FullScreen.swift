import AppKit

enum FullScreen {
    static var isActive: Bool {
        guard !NSApp.isActive else { return false }
        return isFullScreen(NSApp.currentSystemPresentationOptions) || frontmostFillsADisplay
    }

    static func isFullScreen(_ options: NSApplication.PresentationOptions) -> Bool {
        !options.isDisjoint(with: [.fullScreen, .hideMenuBar])
    }

    static func fills(_ windows: [(bounds: CGRect, layer: Int)], displays: [CGRect], menuBarLayer: Int) -> Bool {
        windows.contains { $0.layer >= menuBarLayer && displays.contains($0.bounds) }
    }

    private static var frontmostFillsADisplay: Bool {
        guard let pid = NSWorkspace.shared.frontmostApplication?.processIdentifier,
              let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID) as? [[CFString: Any]]
        else { return false }
        let windows = list.compactMap { info -> (bounds: CGRect, layer: Int)? in
            guard info[kCGWindowOwnerPID] as? pid_t == pid, let layer = info[kCGWindowLayer] as? Int,
                  let dictionary = info[kCGWindowBounds] as? NSDictionary,
                  let bounds = CGRect(dictionaryRepresentation: dictionary) else { return nil }
            return (bounds, layer)
        }
        let displays = NSScreen.screens.compactMap {
            ($0.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? CGDirectDisplayID).map(CGDisplayBounds)
        }
        return fills(windows, displays: displays, menuBarLayer: Int(CGWindowLevelForKey(.mainMenuWindow)))
    }
}
