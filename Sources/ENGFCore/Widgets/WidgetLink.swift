import Foundation

public enum WidgetLink: String, Sendable, CaseIterable, Hashable {
    case lockdownOn = "lockdown-on"
    case openProtection = "open-protection"
    case openMonitor = "open-monitor"
    case openAlerts = "open-alerts"

    public static let scheme = "engf"
    static let host = "widget"

    public var url: URL { URL(string: "\(Self.scheme)://\(Self.host)/\(rawValue)")! }

    public func url(token: String?) -> URL {
        guard let token, Self.isWellFormed(token) else { return url }
        return URL(string: "\(url.absoluteString)?t=\(token)")!
    }

    public static func token(in url: URL) -> String? {
        guard let query = url.query, query.hasPrefix("t="), isWellFormed(String(query.dropFirst(2))) else { return nil }
        return String(query.dropFirst(2))
    }

    static func isWellFormed(_ token: String) -> Bool {
        (16...64).contains(token.count) && token.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
    }

    public var tightens: Bool { self == .lockdownOn }

    public init?(url: URL) {
        guard url.scheme?.lowercased() == Self.scheme, url.host?.lowercased() == Self.host, url.query == nil || Self.token(in: url) != nil, url.fragment == nil,
              url.user == nil, url.port == nil else { return nil }
        let name = url.path.hasPrefix("/") ? String(url.path.dropFirst()) : url.path
        guard let link = WidgetLink(rawValue: name) else { return nil }
        self = link
    }
}
