import Testing
import Foundation
@testable import ENGFCore

@Suite("Incidents")
struct IncidentTests {
    let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    func finding(_ kind: SecurityAlertKind, _ severity: AlertSeverity = .warning, entity: String = "198.51.100.7",
                 apps: [String] = ["Updater"], at offset: TimeInterval = 0) -> SecurityAlert {
        SecurityAlert(kind: kind, severity: severity, message: "m", entity: entity, appNames: apps,
                      occurredAt: t0.addingTimeInterval(offset))
    }

    func confidence(of findings: [SecurityAlert]) -> IncidentConfidence? { IncidentBuilder.incidents(from: findings).first?.confidence }

    @Test func groupsByProgramAcrossHosts() {
        let found = IncidentBuilder.incidents(from: [
            finding(.beacon, entity: "a.example", at: 0), finding(.dga, entity: "b.example", at: 60),
            finding(.beacon, entity: "c.example", apps: ["Other"], at: 30)])
        #expect(found.count == 2)
        let updater = found.first { $0.subject == .program("Updater") }
        #expect(updater?.findings.count == 2)
    }

    @Test func programNamesMatchIgnoringCase() {
        let found = IncidentBuilder.incidents(from: [finding(.beacon, apps: ["Updater"]), finding(.dga, apps: ["updater"], at: 5)])
        #expect(found.count == 1)
    }

    @Test func findingsWithoutProgramGroupByHost() {
        let found = IncidentBuilder.incidents(from: [
            finding(.threatHit, apps: [], at: 0), finding(.portScan, apps: [], at: 10),
            finding(.portScan, entity: "203.0.113.9", apps: [], at: 20)])
        #expect(found.count == 2)
        #expect(found.contains { $0.subject == .host("198.51.100.7") && $0.findings.count == 2 })
    }

    @Test func findingsWithNoProgramAndNoHostAreSkipped() {
        #expect(IncidentBuilder.incidents(from: [finding(.beacon, entity: "app:Tool", apps: [])]).isEmpty)
        #expect(IncidentBuilder.incidents(from: [finding(.beacon, entity: " ", apps: [])]).isEmpty)
    }

    @Test func gapOfAWindowSplitsIncident() {
        let found = IncidentBuilder.incidents(from: [
            finding(.beacon, at: 0), finding(.dga, at: 86_399), finding(.dnsTunnel, at: 86_399 + 86_400)])
        #expect(found.count == 2)
        #expect(found[0].findings.map(\.kind) == [.dnsTunnel])
        #expect(found[1].findings.map(\.kind) == [.beacon, .dga])
    }

    @Test func findingsAreInTimeOrderAndIncidentsNewestFirst() {
        let found = IncidentBuilder.incidents(from: [
            finding(.dga, at: 100), finding(.beacon, at: 0), finding(.portScan, apps: ["Late"], at: 5_000)])
        #expect(found.map(\.subject.name) == ["Late", "Updater"])
        #expect(found[1].findings.map(\.kind) == [.beacon, .dga])
        #expect(found[1].first == t0 && found[1].last == t0.addingTimeInterval(100))
    }

    @Test func collectsDistinctTechniquesAndTactics() {
        let found = IncidentBuilder.incidents(from: [
            finding(.dnsTunnel, at: 0), finding(.dnsCommand, at: 1), finding(.portScan, at: 2), finding(.newHost, at: 3)])
        let ids = found[0].techniques.map(\.id)
        #expect(ids == ["T1046", "T1071.004", "T1572"])
        #expect(found[0].tactics == ["Command and Control", "Discovery"])
    }

    @Test func confidenceRisesWithKindsSeverityAndChainStages() {
        #expect(confidence(of: [finding(.newHost)]) == .low)
        #expect(confidence(of: [finding(.newHost, .info), finding(.cleartext, .info)]) == .low)
        #expect(confidence(of: [finding(.threatHit, .critical)]) == .medium)
        #expect(confidence(of: [
            finding(.threatHit, .critical), finding(.exfiltrationBurst, .critical), finding(.dnsTunnel, .warning)]) == .high)
    }

    @Test func killChainFindingIsHigh() {
        #expect(confidence(of: [finding(.killchain, .critical)]) == .high)
    }

    @Test func infoFindingsDoNotRaiseConfidence() {
        let with = confidence(of: [finding(.beacon, .warning), finding(.dga, .info), finding(.uploadSpike, .info)])
        let without = confidence(of: [finding(.beacon, .warning)])
        #expect(with == without)
    }

    @Test func titleNamesTheMostSevereKind() {
        let found = IncidentBuilder.incidents(from: [
            finding(.newHost, .info, at: 0), finding(.threatHit, .critical, at: 1), finding(.beacon, .warning, at: 2)])
        #expect(found[0].title == "Updater: \(SecurityAlertKind.threatHit.title) and 2 more kinds")
    }

    @Test func emptyInputGivesNoIncidents() {
        #expect(IncidentBuilder.incidents(from: []).isEmpty)
    }
}
