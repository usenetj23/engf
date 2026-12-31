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
            case .appSignature(let why): stored("The signature of eNGF does not verify (\(why))")
            case .filterSignature(let why): stored("The signature of the filter extension in eNGF does not verify (\(why))")
            case .teamMismatch(let app, let filter):
                if let filter { stored("The filter extension is signed by \(filter), eNGF by \(app)") }
                else { stored("The filter extension is signed by no team, eNGF by \(app)") }
            case .versionMismatch(let running, let expected): stored("The filter extension that runs is version \(running), eNGF carries \(expected)")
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
        let expected = inputs.embeddedFilterVersion ?? inputs.appVersion
        let answer = FindingCore.ask(.ownSignature) { w in
            w.optionalText(inputs.appTeamID); w.flag(inputs.app == .valid)
            w.optional(inputs.filter) { $0.flag($1 == .valid); $0.optionalText(inputs.filterTeamID) }
            w.optionalText(inputs.runningFilterVersion); w.text(expected)
        }
        guard var answer else { return .failed([.appSignature("errSecInternalError")]) }
        guard let problems = answer.optional({ $0.list { problem(numbered: $0.number(UInt8.self), of: inputs, expected: expected) } }) else {
            return .skipped(stored("Self check skipped: this build has no team identifier (development build)"))
        }
        return problems.isEmpty ? .passed : .failed(problems)
    }

    private static func problem(numbered number: UInt8, of inputs: Inputs, expected: String) -> Problem {
        func why(_ signature: Signature?) -> String { if case .invalid(let why) = signature { why } else { "" } }
        return switch number {
        case 0: .appSignature(why(inputs.app))
        case 1: .filterSignature(why(inputs.filter))
        case 2: .teamMismatch(app: inputs.appTeamID ?? "", filter: inputs.filterTeamID)
        default: .versionMismatch(running: inputs.runningFilterVersion ?? "", expected: expected)
        }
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
