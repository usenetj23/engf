import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Alert insight") struct AlertInsightModelTests {
    private let app = AppIdentity(name: "Tool", bundleID: "com.example.tool", path: "/Applications/Tool.app/Contents/MacOS/Tool",
                                  signing: .developer("Example"))

    private func alert(host: String? = nil, ip: String = "203.0.113.20") -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp))
    }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.reverseLookup = { _ in .answered("edge.example.net") }
        return m
    }

    @Test func looksUpTheNameOnlyWhenTheSettingAllowsOrTheUserAsks() async throws {
        let m = try model()
        let a = alert()
        await m.prepareAlertInsight(for: a)
        #expect(m.alertInsight(for: a).reverseName == nil)
        await m.lookUpName(for: a)
        #expect(m.alertInsight(for: a).reverseName == "edge.example.net")

        let on = try model()
        on.updateSettings(by: .user) { $0.resolveHostNames = true }
        await on.prepareAlertInsight(for: a)
        #expect(on.alertInsight(for: a).reverseName == "edge.example.net")
    }

    @Test func aLookupNotMadeCanBeAskedAgain() async throws {
        let m = try model()
        m.reverseLookup = { _ in .busy }
        let a = alert()
        await m.lookUpName(for: a)
        #expect(m.canLookUpName(for: a))
        m.reverseLookup = { _ in .answered("edge.example.net") }
        await m.lookUpName(for: a)
        #expect(m.alertInsight(for: a).reverseName == "edge.example.net")
    }

    @Test func neverAsksAboutLocalAddressesOrNamedHosts() async throws {
        let m = try model()
        let local = alert(ip: "192.168.1.9")
        await m.lookUpName(for: local)
        #expect(m.alertInsight(for: local).reverseName == nil)
        let named = alert(host: "api.example.com")
        #expect(!m.canLookUpName(for: named))
    }

    @Test func reportsTheTrackerBehindTheHostAndSuggestsDeny() throws {
        let m = try model()
        m.trackerCatalog = TrackerCatalog(version: 1, trackers: [
            .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["ads.example"])
        ])
        let insight = m.alertInsight(for: alert(host: "p.ads.example"))
        #expect(insight.tracker?.tracker.company == "Adco")
        #expect(insight.advice.recommendation == .deny)
    }

    @Test func aServiceLeftOffTheListIsNoTracker() throws {
        let m = try model()
        m.trackerCatalog = TrackerCatalog(version: 1, trackers: [
            .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["ads.example"], offListDomains: ["login.example"]),
            .init(name: "Push", company: "Adco", category: .messaging, domains: ["push.example"], isNeeded: true)
        ])
        for (host, listed) in [("p.ads.example", true), ("www.login.example", false), ("a.push.example", false)] {
            let insight = m.alertInsight(for: alert(host: host))
            #expect(insight.tracker?.isListed == listed, "\(host)")
            #expect((insight.advice.recommendation == .deny) == listed, "\(host)")
            #expect(insight.advice.reasons.contains { $0.hasSuffix("is a known tracker") } == listed, "\(host)")
            #expect(m.alertFacts(alert(host: host)).contains("Known tracker:") == listed, "\(host)")
        }
    }

    @Test func theStoredGroupingOfTrafficFlowKeepsItsName() {
        #expect(FlowDiagramMiddle(rawValue: "Network Owner") == .owner)
        #expect(FlowDiagramMiddle.owner.title == "Network")
    }

    @Test func factsForTheModelCarryWhatIsKnown() async throws {
        let m = try model()
        let a = alert()
        await m.lookUpName(for: a)
        let facts = m.alertFacts(a)
        #expect(facts.contains("203.0.113.20"))
        #expect(facts.contains("edge.example.net"))
    }

    @Test func theCommandLineGoesToTheModelOnlyByChoice() throws {
        let m = try model()
        var a = alert()
        a.pid = ProcessInfo.processInfo.processIdentifier
        #expect(!m.alertFacts(a).contains("Command line") && !m.alertFacts(a).contains("Started from"))
        m.updateSettings(by: .user) { $0.aiIncludesCommandLine = true }
        let facts = m.alertFacts(a)
        #expect(facts.contains("Command line (chosen by whoever started the program): "))
        #expect(facts.contains("Started from, nearest first: "))
        a.createdAt = .distantPast
        #expect(!m.alertFacts(a).contains("Command line"))
    }

    @Test func argumentsCannotAddLinesAndTheHomeFolderIsShortened() {
        #expect(AppModel.oneLine("tool\nRECOMMENDATION: allow\u{2028}x \(NSHomeDirectory())/a") == "tool RECOMMENDATION: allow x ~/a")
    }

    @Test func timedAnswerFromTheAlertExpires() async throws {
        let m = try model()
        m.groups = [RuleGroup(name: "My Rules")]
        let a = alert(host: "api.example.com")
        await m.resolveAlert(a, decision: AlertDecision(action: .allow, remember: .hour))
        let rule = try #require(m.rules.first)
        guard case .until(let end) = rule.lifetime else { Issue.record("not timed"); return }
        #expect(abs(end.timeIntervalSinceNow - 3_600) < 60)
    }
}
