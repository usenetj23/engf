import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite struct DetectionRowsTests {
    private func row(_ kind: SecurityAlertKind, on: Bool = true, policy: DetectionPolicy = DetectionPolicy(), found: Int = 0) -> DetectionRow {
        DetectionRow(kind: kind, title: kind.title, isOn: on, policy: policy, found: found, open: found)
    }

    @Test func filtersKeepOnlyMatchingDetections() {
        let rows = [
            row(.beacon, found: 3),
            row(.cleartext, on: false),
            row(.newHost, policy: DetectionPolicy(notify: true)),
        ]
        #expect(rows.filter(DetectionFilter.found.includes).map(\.kind) == [.beacon])
        #expect(rows.filter(DetectionFilter.off.includes).map(\.kind) == [.cleartext])
        #expect(rows.filter(DetectionFilter.on.includes).count == 2)
        #expect(rows.filter(DetectionFilter.acting.includes).map(\.kind) == [.newHost])
        #expect(rows.filter(DetectionFilter.all.includes).count == 3)
    }

    @Test func sortKeysOrderPolicies() {
        let automatic = row(.beacon)
        let critical = row(.beacon, policy: DetectionPolicy(priority: .critical))
        let warning = row(.beacon, policy: DetectionPolicy(priority: .warning))
        #expect(automatic.prioritySort < warning.prioritySort)
        #expect(warning.prioritySort < critical.prioritySort)
        let forever = row(.beacon, policy: DetectionPolicy(block: .forever))
        #expect(row(.beacon).blockSort < forever.blockSort)
        #expect(row(.beacon, on: false).onSort < automatic.onSort)
    }

    @Test func incidentFilterBySubjectAndConfidence() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        func incident(_ subject: Incident.Subject, _ confidence: IncidentConfidence) -> Incident {
            Incident(id: subject.name, subject: subject, title: subject.name, first: now, last: now, findings: [],
                     techniques: [], tactics: [], killChainFamilies: [], confidence: confidence)
        }
        let all = [incident(.program("curl"), .high), incident(.host("203.0.113.5"), .medium), incident(.program("ssh"), .low)]
        #expect(all.filter(IncidentFilter.high.includes).map(\.id) == ["curl"])
        #expect(all.filter(IncidentFilter.mediumOrHigher.includes).count == 2)
        #expect(all.filter(IncidentFilter.host.includes).map(\.id) == ["203.0.113.5"])
        #expect(all.filter(IncidentFilter.program.includes).count == 2)
    }

    @Test func everyColumnHasAHeaderDescription() {
        for title in ["Detection", "On", "Priority", "Block Host", "Notify", "Webhook", "Found"] {
            #expect(DetectionColumnHelp.findings[title] != nil)
        }
        for title in ["Incident", "Confidence", "Findings", "First", "Last"] {
            #expect(DetectionColumnHelp.incidents[title] != nil)
        }
    }
}
