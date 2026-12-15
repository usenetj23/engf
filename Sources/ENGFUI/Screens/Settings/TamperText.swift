import Foundation
import ENGFCore

enum TamperText {
    static func failedUnlocks(_ tally: FailedUnlockTally) -> String {
        guard tally.count > 0, let last = tally.last else { return "None" }
        let when = last.formatted(date: .abbreviated, time: .shortened)
        return "\(tally.count) since the last unlock, the last on \(when)"
    }

    static func lastChange(_ change: ConfigurationChange?) -> String {
        guard let change else { return "None recorded yet" }
        return "\(change.kind.title), \(change.time.formatted(date: .abbreviated, time: .shortened))"
    }

    static func selfCheck(_ outcome: SelfIntegrity.Outcome?) -> String {
        switch outcome {
        case nil: "Not run yet"
        case .passed: "Signature of eNGF and its filter extension verified"
        case .skipped: "Skipped, this build has no team identifier"
        case .failed(let problems): problems.first?.text ?? "Failed"
        }
    }
}
