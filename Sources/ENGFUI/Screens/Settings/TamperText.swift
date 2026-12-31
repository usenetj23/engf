import Foundation
import ENGFCore

enum TamperText {
    static func failedUnlocks(_ tally: FailedUnlockTally) -> String {
        guard tally.count > 0, let last = tally.last else { return tr("None") }
        let when = last.formatted(date: .abbreviated, time: .shortened)
        return tr("\(tally.count) since the last unlock, the last on \(when)")
    }

    static func lastChange(_ change: ConfigurationChange?) -> String {
        guard let change else { return tr("None recorded yet") }
        return tr("\(change.kind.title), \(change.time.formatted(date: .abbreviated, time: .shortened))")
    }

    static func selfCheck(_ outcome: SelfIntegrity.Outcome?) -> String {
        switch outcome {
        case nil: tr("Not run yet")
        case .passed: tr("Signature of eNGF and its filter extension verified")
        case .skipped: tr("Skipped, this build has no team identifier")
        case .failed(let problems): problems.first.map { shown($0.text) } ?? tr("Failed")
        }
    }
}
