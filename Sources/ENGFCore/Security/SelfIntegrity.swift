import Foundation

public enum SelfIntegrity {
    public enum Signature: Sendable, Equatable {
        case valid
        case invalid(String)
    }

    public struct Inputs: Sendable, Equatable {
        public var appTeamID: String?
        public var app: Signature
        public var filter: Signature?
        public var filterTeamID: String?
        public var runningFilterVersion: String?
        public var appVersion: String
        public var embeddedFilterVersion: String?

        public init(appTeamID: String?, app: Signature, filter: Signature? = nil, filterTeamID: String? = nil,
                    runningFilterVersion: String? = nil, appVersion: String, embeddedFilterVersion: String? = nil) {
            self.appTeamID = appTeamID; self.app = app; self.filter = filter; self.filterTeamID = filterTeamID
            self.runningFilterVersion = runningFilterVersion; self.appVersion = appVersion
            self.embeddedFilterVersion = embeddedFilterVersion
        }
    }

    public enum Problem: Sendable, Equatable {
        case appSignature(String)
        case filterSignature(String)
        case teamMismatch(app: String, filter: String?)
        case versionMismatch(running: String, expected: String)

        public var text: String {
            switch self {
            case .appSignature(let why): "The signature of eNGF does not verify (\(why))"
            case .filterSignature(let why): "The signature of the filter extension in eNGF does not verify (\(why))"
            case .teamMismatch(let app, let filter): "The filter extension is signed by \(filter ?? "no team"), eNGF by \(app)"
            case .versionMismatch(let running, let expected): "The filter extension that runs is version \(running), eNGF carries \(expected)"
            }
        }

        public var isVersionOnly: Bool {
            if case .versionMismatch = self { return true }
            return false
        }
    }

    public enum Outcome: Sendable, Equatable {
        case passed
        case skipped(String)
        case failed([Problem])

        public var isVersionOnly: Bool {
            if case .failed(let problems) = self { return problems.allSatisfy(\.isVersionOnly) }
            return false
        }
    }

    public static func decide(_ inputs: Inputs) -> Outcome {
        guard let team = inputs.appTeamID, !team.isEmpty else {
            return .skipped("Self check skipped: this build has no team identifier (development build)")
        }
        var problems: [Problem] = []
        if case .invalid(let why) = inputs.app { problems.append(.appSignature(why)) }
        if let filter = inputs.filter {
            if case .invalid(let why) = filter { problems.append(.filterSignature(why)) }
            if inputs.filterTeamID != team { problems.append(.teamMismatch(app: team, filter: inputs.filterTeamID)) }
        }
        if let running = inputs.runningFilterVersion {
            let expected = inputs.embeddedFilterVersion ?? inputs.appVersion
            if running != expected { problems.append(.versionMismatch(running: running, expected: expected)) }
        }
        return problems.isEmpty ? .passed : .failed(problems)
    }

    public static func alert(for problems: [Problem], at date: Date) -> SecurityAlert {
        SecurityAlert(kind: .selfIntegrity, severity: .critical,
                      message: problems.map(\.text).joined(separator: ". "),
                      entity: "eNGF", appNames: ["eNGF"], occurredAt: date)
    }

    public static func auditEntry(for outcome: Outcome) -> (event: String, detail: String) {
        switch outcome {
        case .passed: ("self check", "passed")
        case .skipped(let why): ("self check", why)
        case .failed(let problems): ("self check failed", problems.map(\.text).joined(separator: "; "))
        }
    }
}
