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

    static let teamIDs: [String: String] = [
        "com.google.Chrome": "EQHXZ8M8AV",
        "com.google.Chrome.helper": "EQHXZ8M8AV",
        "com.microsoft.edgemac": "UBF8T346G9",
        "com.microsoft.edgemac.helper": "UBF8T346G9",
        "com.operasoftware.Opera": "A2P9LX4JPN",
        "com.operasoftware.OperaGX": "A2P9LX4JPN",
        "com.operasoftware.Opera.helper": "A2P9LX4JPN",
        "app.zen-browser.zen": "9V5K9TP787",
        "org.mozilla.firefox": "43AQ936H96",
        "org.mozilla.firefoxdeveloperedition": "43AQ936H96",
    ]
    static let appleBrowsers: Set<String> = ["com.apple.Safari", "com.apple.SafariTechnologyPreview"]

    public static func isVerifiedBrowser(_ app: AppIdentity) -> Bool {
        [app.bundleID, app.helperBundleID].compactMap { $0 }.contains { id in
            if appleBrowsers.contains(id) { return app.signing.kind == .appleSystem }
            guard app.signing.kind == .developerID else { return false }
            guard let team = teamIDs[id] else { return bundleIDs.contains(id) }
            return app.signing.teamID == team
        }
    }
}
