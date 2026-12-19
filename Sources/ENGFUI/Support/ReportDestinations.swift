import Foundation

nonisolated public struct ReportDestinations: Sendable, Equatable {
    public var issuesURL: URL?
    public var supportEmail: String?
    public var contactURL: URL?
    public var donateURL: URL?

    public init(issuesURL: URL?, supportEmail: String?, contactURL: URL? = nil, donateURL: URL? = nil) {
        (self.issuesURL, self.supportEmail, self.contactURL, self.donateURL) = (issuesURL, supportEmail, contactURL, donateURL)
    }

    static let issuesURLKey = "ENGFIssuesURL"
    static let supportEmailKey = "ENGFSupportEmail"
    static let contactURLKey = "ENGFContactURL"
    static let donateURLKey = "ENGFDonateURL"

    public init(infoDictionary info: [String: Any]?) {
        let plist = PlistSettings(info)
        self.init(issuesURL: plist.secureURL(Self.issuesURLKey),
                  supportEmail: plist.text(Self.supportEmailKey).flatMap { $0.contains("@") ? $0 : nil },
                  contactURL: plist.secureURL(Self.contactURLKey),
                  donateURL: plist.secureURL(Self.donateURLKey))
    }

    public static var main: ReportDestinations { ReportDestinations(infoDictionary: Bundle.main.infoDictionary) }
}

nonisolated private struct PlistSettings {
    let info: [String: Any]?

    init(_ info: [String: Any]?) { self.info = info }

    func text(_ key: String) -> String? {
        guard let raw = info?[key] as? String else { return nil }
        let value = raw.trimmingCharacters(in: .whitespaces)
        if value.isEmpty || value.hasPrefix("$(") { return nil }
        return value
    }

    func secureURL(_ key: String) -> URL? {
        guard let value = text(key), let url = URL(string: value), url.scheme == "https" else { return nil }
        return url
    }
}
