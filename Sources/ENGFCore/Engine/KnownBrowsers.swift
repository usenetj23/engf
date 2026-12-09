import Foundation

public enum KnownBrowsers {
    public static let bundleIDs: Set<String> = [
        "com.apple.Safari",
        "com.apple.SafariTechnologyPreview",
        "com.google.Chrome",
        "com.google.Chrome.helper",
        "org.mozilla.firefox",
        "org.mozilla.firefoxdeveloperedition",
        "com.brave.Browser",
        "com.microsoft.edgemac",
        "company.thebrowser.Browser",
        "com.operasoftware.Opera",
        "com.vivaldi.Vivaldi",
        "app.zen-browser.zen",
        "com.kagi.kagimacOS",
        "io.gitlab.librewolf-community",
        "net.waterfox.waterfox",
        "org.torproject.torbrowser",
    ]

    static let nameMarkers: [String] = [
        "Safari", "Chrome", "Firefox", "Brave", "Edge", "Arc", "Opera", "Vivaldi", "Chromium",
    ]

    public static func isBrowser(_ app: AppIdentity) -> Bool {
        if let bundleID = app.bundleID, bundleIDs.contains(bundleID) { return true }
        if let helper = app.helperBundleID, bundleIDs.contains(helper) { return true }
        let words = app.name.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map { $0.lowercased() }
        return words.contains { word in nameMarkers.contains { $0.lowercased() == word } }
    }
}