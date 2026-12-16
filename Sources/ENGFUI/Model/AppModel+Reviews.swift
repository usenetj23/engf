import Foundation
import ENGFCore

extension AppModel {
    func reviewState(of finding: SecurityAlert) -> ReviewState { findingReviews.state(of: finding) }
    func reviewState(of incident: Incident) -> ReviewState { findingReviews.state(of: incident) }

    func setReviewState(_ state: ReviewState, for findings: [SecurityAlert], now: Date = Date()) {
        for finding in findings { findingReviews.set(state, key: FindingReviewLedger.key(finding), at: now) }
        persistFindingReviews()
    }

    func setReviewState(_ state: ReviewState, for incidents: [Incident], now: Date = Date()) {
        for incident in incidents { findingReviews.set(state, key: FindingReviewLedger.key(incident), at: now) }
        persistFindingReviews()
    }

    var openSecurityAlerts: [SecurityAlert] { securityAlerts.filter { findingReviews.state(of: $0) == .open } }

    func reviewLabel(of finding: SecurityAlert) -> String {
        findingReviews.hasRecurred(finding) ? "Reviewed, recurred" : reviewState(of: finding).title
    }

    func reviewLabel(of incident: Incident) -> String {
        findingReviews.hasRecurred(incident) ? "Reviewed, recurred" : reviewState(of: incident).title
    }

    func persistFindingReviews() {
        if let json = try? JSONEncoder().encode(findingReviews) {
            persist(.setting(StoreKey.findingReviews, String(decoding: json, as: UTF8.self)))
        }
    }
}
