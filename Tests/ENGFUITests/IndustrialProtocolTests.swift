import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Industrial protocols") struct IndustrialProtocolTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func contact(_ name: String = "tool", port: UInt16 = 102, kind: ApplicationProtocol? = .s7comm, sent: UInt64 = 100, at: Date? = nil,
                         signing: CodeSigning = CodeSigning(kind: .adHoc), direction: TrafficDirection = .outgoing, denied: Bool = false) -> Connection {
        var c = Connection(app: AppIdentity(name: name, path: "/usr/local/bin/\(name)", signing: signing),
                           endpoint: Endpoint(host: nil, ip: "192.0.2.7", port: port, transport: .tcp), direction: direction, bytesSent: sent,
                           firstSeen: at ?? now, verdict: Verdict(action: denied ? .deny : .allow, source: .modeDefault(.silentAllow), reason: "test"))
        c.identifiedProtocol = kind.map { IdentifiedProtocol(kind: $0) }
        return c
    }

    private func messages(_ connections: [Connection]) -> [String] {
        var watch = IndustrialWatch()
        _ = watch.observe([], now: now)
        _ = watch.observe(connections, now: now)
        return watch.findings(connections: connections, now: now).map(\.message)
    }

    @Test func theFirstUseIsReportedOnceAndNotTheNextDay() {
        var watch = IndustrialWatch()
        _ = watch.observe([], now: now)
        let isChanged = watch.observe([contact()], now: now)
        #expect(isChanged)
        #expect(watch.findings(connections: [contact()], now: now).map(\.message) == ["tool used an industrial protocol for the first time. S7comm: 192.0.2.7"])
        for day in 1 ... 5 {
            let then = now.addingTimeInterval(Double(day) * 86_400 + 60), again = contact(at: then)
            _ = watch.observe([again], now: then)
            #expect(watch.findings(connections: [again], now: then).isEmpty)
        }
    }

    @Test func whatTheHistoryHoldsIsLearned() {
        var watch = IndustrialWatch()
        _ = watch.observe([contact()], now: now)
        #expect(watch.isLearned && watch.findings(connections: [contact()], now: now).isEmpty)
        _ = watch.observe([contact(), contact(port: 502, kind: .modbus)], now: now)
        #expect(watch.findings(connections: [contact(), contact(port: 502, kind: .modbus)], now: now).map(\.message)
            == ["tool used an industrial protocol for the first time. Modbus/TCP: 192.0.2.7"])
    }

    @Test func aToolThatAnEarlierENGFNamedWronglyIsLearnedByItsPort() {
        var watch = IndustrialWatch()
        _ = watch.observe([contact(kind: .rdp), contact(port: 4_840, kind: .unknown)], now: now)
        let later = [contact(), contact(port: 4_840, kind: .opcUA)]
        _ = watch.observe(later, now: now)
        #expect(watch.findings(connections: later, now: now).isEmpty)
    }

    @Test func aHiddenProgramLeavesNoTrace() {
        let m = AppModel.preview, now = Date()
        m.refreshSecurityIntelligence(now: now)
        m.updateSettings { $0.hiddenApps = [HiddenApp(id: contact().app.id, name: "tool")] }
        m.handle(.opened(contact(at: now)))
        m.handle(.inspected(InspectionReport(connectionID: contact(at: now).id, host: "192.0.2.7", port: 102, identified: IdentifiedProtocol(kind: .s7comm))))
        m.refreshSecurityIntelligence(now: now)
        #expect(m.industrialWatch.programs.isEmpty && !m.securityAlerts.contains { $0.kind == .industrialProtocol })
    }

    @Test func thePortCountsOnlyWhenTheContentWasNotRead() {
        #expect(messages([contact(port: 4_840, kind: nil)])
            == ["tool used a port of industrial controllers for the first time, the content was not read. TCP 4840: 192.0.2.7"])
        #expect(messages([contact(port: 4_840, kind: .tls), contact(port: 102, kind: .unknown), contact(port: 102, kind: .rdp), contact(port: 502, kind: nil, sent: 0)]).isEmpty)
        #expect(messages([contact(port: 10_502, kind: .modbus), contact(port: 502, kind: nil)]) == ["tool used an industrial protocol for the first time. Modbus/TCP: 192.0.2.7"])
    }

    @Test func incomingAndDeniedConnectionsAreLeftOut() {
        #expect(messages([contact(direction: .incoming), contact(denied: true)]).isEmpty)
    }

    @Test func theSignatureDecidesTheSeverity() {
        var watch = IndustrialWatch()
        _ = watch.observe([], now: now)
        let all = [contact("signed", signing: CodeSigning(kind: .developerID, teamID: "TEAM123456")), contact("unknown")]
        _ = watch.observe(all, now: now)
        #expect(watch.findings(connections: all, now: now).map(\.severity) == [.info, .warning])
    }

    @Test func theFeedShowsItUntilTheKindIsTurnedOff() throws {
        let m = AppModel.preview, now = Date()
        m.refreshSecurityIntelligence(now: now)
        m.handle(.opened(contact(at: now)))
        m.refreshSecurityIntelligence(now: now)
        #expect(m.securityAlerts.filter { $0.kind == .industrialProtocol }.count == 1)
        let read = try JSONDecoder().decode(IndustrialWatch.self, from: JSONEncoder().encode(m.industrialWatch))
        #expect(read == m.industrialWatch)
        m.updateSettings { $0.alertsIgnoredKinds = [SecurityAlertKind.industrialProtocol.rawValue] }
        m.refreshSecurityIntelligence(now: now)
        #expect(!m.securityAlerts.contains { $0.kind == .industrialProtocol })
        m.clearHistory()
        #expect(!m.industrialWatch.isLearned)
    }
}
