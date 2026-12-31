public enum FilterProblem {
    public static var notInBuild: String { stored("The filter extension is not part of this build") }
    public static var notSigned: String { stored("This build is not signed by a developer team") }
    public static var installing: String { stored("Installing the filter extension…") }
    public static var needsApproval: String { stored("Allow “eNGF” in System Settings › General › Login Items & Extensions › Network Extensions") }
    public static var needsRestart: String { stored("Restart your Mac to finish installing the filter extension") }
    public static var noServiceName: String { stored("The filter extension in this build has no service name") }
    public static var lostContact: String { stored("Lost contact with the filter extension; reconnecting") }
    public static var settingsRejected: String { stored("the filter rejected the settings") }
    public static var notConfigured: String { stored("not configured") }
    public static var fileUnreadable: String { stored("the saved file cannot be read") }
    public static var fileNotDecrypted: String { stored("the saved file cannot be decrypted") }
    public static var keyGone: String { stored("the Keychain no longer has their key") }
    public static var keyNotGiven: String { stored("the Keychain did not give their key") }
    public static func keyLate(seconds: Int) -> String { stored("the Keychain gave their key late, seconds: \(String(seconds))") }
    public static func notInstalled(_ error: any Error) -> String { stored("The filter extension could not be installed (\(error.localizedDescription))") }
    public static func settingUnreadable(_ error: any Error) -> String { stored("The filter configuration could not be read (\(error.localizedDescription))") }
    public static func notAllowed(_ error: any Error) -> String { stored("The filter was not allowed in System Settings (\(error.localizedDescription))") }
}
