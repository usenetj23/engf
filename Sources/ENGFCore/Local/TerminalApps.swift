import Foundation

public enum TerminalApps {
    static let known: [String: String?] = [
        "com.apple.Terminal": nil,
        "com.apple.dt.Xcode": "59GAB85EFG",
        "com.googlecode.iterm2": "H7V7XYVQ7D",
        "dev.warp.Warp-Stable": "2BBY89MBSN",
        "com.microsoft.VSCode": "UBF8T346G9",
        "dev.zed.Zed": "MQ55VZLNZQ",
    ]

    public static func contains(_ signing: CodeSigning) -> Bool {
        guard signing.isVerified, signing.isDevelopment != true, let identifier = signing.identifier,
              let team = known[identifier] else { return false }
        if signing.kind == .appleSystem { return identifier.hasPrefix("com.apple.") }
        return team != nil && signing.teamID == team
    }
}
