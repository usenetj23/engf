import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@Suite("Trackers report") struct TrackerReportTests {
    static let catalog = TrackerCatalog(version: 1, trackers: [
        .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["pixel.example"]),
        .init(name: "Stats", company: "Adco", category: .analytics, domains: ["stats.example"]),
        .init(name: "Crashes", company: "Bugco", category: .crashReporting, domains: ["crash.example"]),
        .init(name: "Push", company: "Pushco", category: .messaging, domains: ["push.example"], isNeeded: true),
    ])
    static let mail = AppIdentity(name: "Mail", bundleID: "com.example.mail", path: "/Applications/Mail.app/Contents/MacOS/Mail", signing: .apple)
    static let notes = AppIdentity(name: "Notes", bundleID: "com.example.notes", path: "/Applications/Notes.app/Contents/MacOS/Notes", signing: .apple)
    static let now = Date(timeIntervalSinceReferenceDate: 800_000_000)

    static func total(_ app: AppIdentity, _ host: String?, _ connections: Int, denied: Int = 0, ago: TimeInterval = 0) -> ConnectionTotals.Total {
        ConnectionTotals.Total(app: app, host: host, lastSeen: now - ago, bytesSent: 0, bytesReceived: 0,
                               connections: connections, denied: denied, flows: connections, deniedFlows: denied, isLive: false)
    }

    static let report = TrackerReport(totals: [
        total(mail, "a.pixel.example", 3, denied: 1, ago: 60),
        total(mail, "A.Pixel.Example.", 2, ago: 10),
        total(mail, "stats.example", 5),
        total(mail, "unknown.example", 40),
        total(mail, nil, 9),
        total(notes, "crash.example", 4, denied: 4, ago: 30),
        total(notes, "push.example", 6),
    ], catalog: catalog)

    @Test func spellingsOfOneHostAreCountedTogetherAndUnknownHostsSkipped() throws {
        let mail = try #require(Self.report.apps.first { $0.app.id == Self.mail.id })
        #expect(mail.contacts.map(\.host) == ["a.pixel.example", "stats.example"])
        let pixel = try #require(mail.contacts.first)
        #expect(pixel.allowed == 4 && pixel.blocked == 1 && pixel.lastSeen == Self.now - 10 && pixel.domain == "pixel.example")
    }

    @Test func appsAndCompaniesAreBusiestFirstThenByName() {
        #expect(Self.report.apps.map(\.app.name) == ["Mail", "Notes"])
        #expect(Self.report.companies.map(\.company) == ["Adco", "Pushco", "Bugco"])
        let tied = TrackerReport(totals: [Self.total(Self.notes, "stats.example", 2), Self.total(Self.mail, "crash.example", 2)], catalog: Self.catalog)
        #expect(tied.apps.map(\.app.name) == ["Mail", "Notes"])
        #expect(tied.companies.map(\.company) == ["Adco", "Bugco"])
    }

    @Test func entriesAddUpTheirContacts() throws {
        let mail = try #require(Self.report.apps.first)
        #expect(mail.connections == 10 && mail.blocked == 1 && mail.trackerCount == 2 && mail.companies == ["Adco"])
        #expect(mail.lastSeen == Self.now)
        let adco = try #require(Self.report.companies.first)
        #expect(adco.trackers == ["Pixel", "Stats"] && adco.appCount == 1 && adco.allowed == 9)
        #expect(adco.contacts.map(\.id) == ["\(Self.mail.id)|a.pixel.example", "\(Self.mail.id)|stats.example"])
    }

    @Test func anEmptyCatalogOrNoTrackerHostMakesAnEmptyReport() {
        #expect(TrackerReport(totals: [Self.total(Self.mail, "unknown.example", 1)], catalog: Self.catalog).isEmpty)
        #expect(TrackerReport(totals: [Self.total(Self.mail, "pixel.example", 1)], catalog: .empty).isEmpty)
    }

    @Test func searchFindsAppsAndCompaniesByEveryName() {
        let report = Self.report
        #expect(report.apps(matching: "  ").count == 2)
        #expect(report.apps(matching: "notes").map(\.app.name) == ["Notes"])
        #expect(report.apps(matching: "PIXEL").map(\.app.name) == ["Mail"])
        #expect(report.apps(matching: "bugco").map(\.app.name) == ["Notes"])
        #expect(report.apps(matching: "nothing").isEmpty)
        #expect(report.companies(matching: "mail").map(\.company) == ["Adco"])
        #expect(report.companies(matching: "crash.ex").map(\.company) == ["Bugco"])
        #expect(report.companies(matching: "push").map(\.company) == ["Pushco"])
    }

    @Test func theSummaryCountsAppsTrackersAndCompanies() {
        #expect(Self.report.summary(over: .d7) == "2 apps, 4 trackers from 3 companies, last 7 days")
        let one = TrackerReport(totals: [Self.total(Self.mail, "stats.example", 1)], catalog: Self.catalog)
        #expect(one.summary(over: .h1) == "1 app, 1 tracker from 1 company, last hour")
        #expect(TrackerReport().summary(over: .all) == "All history")
    }

    @Test func rangesKeepTheirSavedNamesTitlesAndLengths() {
        #expect(TrackerReportRange.allCases.map(\.rawValue) == ["h1", "h24", "d7", "d30", "all"])
        #expect(TrackerReportRange.allCases.map(\.title) == ["Last hour", "Last 24 hours", "Last 7 days", "Last 30 days", "All history"])
        #expect(TrackerReportRange.allCases.map(\.duration) == [3600, 86_400, 604_800, 2_592_000, nil])
        #expect(TrackerReportRange.all.start(before: Self.now) == .distantPast)
        #expect(TrackerReportRange.h1.start(before: Self.now) == Self.now - 3600)
    }

    @Test func thePlanAddsMissingDomainsAndTurnsOnOnlyWhenAsked() {
        let group = UUID()
        func rule(_ domain: String, on: Bool) -> Rule {
            Rule(action: .deny, condition: RuleCondition(server: .domain(domain)), isEnabled: on, groupID: group)
        }
        let off = rule("stats.example", on: false), on = rule("pixel.example", on: true)
        let turningOn = TrackerRulePlan(domains: ["crash.example", "pixel.example", "stats.example"], existing: [off, on], enablingExisting: true)
        #expect(turningOn.newDomains == ["crash.example"] && turningOn.rulesToEnable == [off.id])
        let extending = TrackerRulePlan(domains: ["crash.example", "stats.example"], existing: [off, on], enablingExisting: false)
        #expect(extending.newDomains == ["crash.example"] && extending.rulesToEnable.isEmpty)
        #expect(TrackerRulePlan(domains: ["pixel.example"], existing: [on], enablingExisting: true).isEmpty)
    }

    @Test func newRulesSayWhoseTrackerTheyBlock() {
        #expect(TrackerRulePlan.note(company: "Adco") == "Tracker of Adco, blocked from the Trackers report.")
        #expect(TrackerRulePlan.note(company: nil) == "Blocked from the Trackers report.")
    }

    @MainActor @Test func theSwitchExplainsEachState() {
        let app = Self.mail
        #expect(TrackerBlocking(blockable: 0, blocked: 0, needed: ["Push"]).isOn == false)
        #expect(TrackerBlockSwitch.help(TrackerBlocking(blockable: 0, blocked: 0, needed: []), app) == "Mail contacted only trackers that apps need.")
        #expect(TrackerBlockSwitch.help(TrackerBlocking(blockable: 2, blocked: 2, needed: []), app) == "Mail can’t reach its trackers. Turn off to remove the rules.")
        #expect(TrackerBlockSwitch.help(TrackerBlocking(blockable: 3, blocked: 1, needed: []), app) == "1 of 3 tracker domains are blocked. Turn on to block the rest.")
        #expect(TrackerBlockSwitch.help(TrackerBlocking(blockable: 2, blocked: 0, needed: []), app) == "Adds a rule that denies each tracker Mail contacted.")
    }

    @MainActor @Test func theCompanyInspectorListsAppsByName() {
        let contacts = Self.report.companies.flatMap(\.contacts)
        #expect(TrackersCompanyInspector.byApp(contacts).map(\.app.name) == ["Mail", "Notes"])
    }
}
