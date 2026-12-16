import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Finding review states in the model") struct FindingReviewModelTests {
    private func model(now: Date) -> AppModel {
        let m = T.model()
        m.updateSettings { $0.shortcutsMayReadConnections = true }
        m.securityAlerts = [
            SecurityAlert(kind: .beacon, severity: .warning, message: "Regular calls", entity: "a.example", appNames: ["Slack"], occurredAt: now),
            SecurityAlert(kind: .threatHit, severity: .critical, message: "Known bad", entity: "b.example", appNames: ["Browser"],
                          occurredAt: now.addingTimeInterval(-60)),
        ]
        return m
    }

    @Test func badgeAndWidgetCountOnlyOpenFindings() {
        let now = Date()
        let m = model(now: now)
        #expect(m.securityAlertCount == 2)
        let critical = m.securityAlerts[1]
        m.setReviewState(.resolved, for: [critical], now: now)
        #expect(m.securityAlertCount == 1)
        #expect(m.reviewState(of: critical) == .resolved)
        #expect(m.widgetSnapshot(now: now).finding == nil)
        m.setReviewState(.reviewed, for: [m.securityAlerts[0]], now: now)
        #expect(m.securityAlertCount == 0)
    }

    @Test func recurrenceReopensResolvedFinding() {
        let now = Date()
        let m = model(now: now)
        m.setReviewState(.resolved, for: [m.securityAlerts[0]], now: now)
        var again = m.securityAlerts[0]
        again.occurredAt = now.addingTimeInterval(120)
        m.securityAlerts[0] = again
        #expect(m.reviewState(of: again) == .open)
        #expect(m.securityAlertCount == 2)
    }

    @Test func incidentStateAndRecurrenceLabel() throws {
        let now = Date()
        let m = model(now: now)
        let incident = try #require(m.incidents.first { $0.subject == .program("Slack") })
        m.setReviewState(.reviewed, for: [incident], now: now)
        #expect(m.reviewLabel(of: incident) == "Reviewed")
        var again = m.securityAlerts[0]
        again.occurredAt = now.addingTimeInterval(300)
        m.securityAlerts[0] = again
        let later = try #require(m.incidents.first { $0.subject == .program("Slack") })
        #expect(m.reviewState(of: later) == .reviewed)
        #expect(m.reviewLabel(of: later) == "Reviewed, recurred")
        #expect(m.reviewState(of: again) == .open)
    }

    @Test func shortcutsAndCommandLineShowTheState() async throws {
        let now = Date()
        let m = model(now: now)
        m.setReviewState(.resolved, for: [m.securityAlerts[1]], now: now)
        let lines = try m.shortcutFindings(atLeast: nil, limit: 10)
        #expect(lines.contains { $0.hasPrefix("Critical, Threat Intel, Resolved") })
        #expect(lines.contains { $0.hasPrefix("Warning, ") && $0.contains(", Open, ") })
        #expect(try m.shortcutIncidents(limit: 10).allSatisfy { $0.contains("Open") || $0.contains("Resolved") })
        let table = try await m.controlReports(ControlCall(path: ["alerts", "list"], json: true))
        #expect(table.contains(#""state":"Resolved""#) || table.contains(#""state" : "Resolved""#))
        let incidents = try await m.controlReports(ControlCall(path: ["incident", "list"]))
        #expect(incidents.split(separator: "\n").allSatisfy { $0.hasSuffix("\tOpen") })
        let csv = await m.handleControl(ControlRequest(command: .alertsList)).output
        #expect(csv.hasPrefix("time,severity,kind,entity,apps,message,state") && csv.contains(",Resolved"))
    }
}
