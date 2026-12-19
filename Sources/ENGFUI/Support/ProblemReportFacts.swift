import Foundation

nonisolated public struct ProblemReport: Sendable, Equatable {
    public var appVersion: String
    public var macOSVersion: String
    public var mac: String
    public var filter: String
    public var happened = ""

    public init(appVersion: String, macOSVersion: String, mac: String, filter: String) {
        (self.appVersion, self.macOSVersion, self.mac, self.filter) = (appVersion, macOSVersion, mac, filter)
    }

    static let issueTemplate = "bug.yml"
    static let emailSubject = "eNGF problem report"
    static let happenedLimit = 2_000

    var facts: String {
        [("eNGF", appVersion), ("macOS", macOSVersion), ("Mac", mac), ("Filter", filter)]
            .map { "\($0.0): \($0.1)" }
            .joined(separator: "\n")
    }

    var emailBody: String {
        ["What happened:", "", "", "Steps to reproduce:", "", "", facts].joined(separator: "\n")
    }

    public func diagnostics(log: [String]) -> String {
        guard !log.isEmpty else { return facts }
        let heading = "Log of the eNGF app, last \(Self.logWindowMinutes) minutes:"
        return ([facts, "", heading] + log).joined(separator: "\n")
    }
}

nonisolated extension ProblemReport {
    public func issueURL(base: URL) -> URL? {
        guard var form = URLComponents(url: base, resolvingAgainstBaseURL: false) else { return nil }
        form.queryItems = (form.queryItems ?? []) + issueFields
        return form.url
    }

    private var issueFields: [URLQueryItem] {
        let fields = [("template", Self.issueTemplate), ("version", appVersion), ("macos", macOSVersion), ("mac", mac), ("filter", filter)]
        let described = happened.isEmpty ? [] : [("what-happened", String(happened.prefix(Self.happenedLimit)))]
        return (fields + described).map { URLQueryItem(name: $0.0, value: $0.1) }
    }

    public func mailURL(to address: String) -> URL? {
        var message = URLComponents()
        message.scheme = "mailto"
        message.path = address
        message.queryItems = [URLQueryItem(name: "subject", value: Self.emailSubject), URLQueryItem(name: "body", value: emailBody)]
        message.percentEncodedQuery = message.percentEncodedQuery.map { $0.replacingOccurrences(of: "+", with: "%2B") }
        return message.url
    }
}
