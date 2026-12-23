import Foundation
import Testing
@testable import ENGFCore

@Suite("New app report") struct NewAppReportTests {
    private static let now = Date(timeIntervalSince1970: 1_800_000_000)
    private static let day: TimeInterval = 86_400
    private static let app = AppIdentity(name: "Notes Plus", bundleID: "com.example.notes", path: "/Applications/Notes Plus.app/Contents/MacOS/Notes",
                                         signing: .developer("Example", team: "ABCDE12345"))
    private static let trackers = TrackerCatalog(version: 1, trackers: [
        .init(name: "Pixel", company: "Adco", category: .advertising, domains: ["stats.example.com"]),
        .init(name: "Push", company: "Pushco", category: .analytics, domains: ["push.example.org"], isNeeded: true),
    ])

    private static func contact(_ host: String?, ip: String = "203.0.113.7", port: UInt16 = 443, country: String? = nil, app: AppIdentity = app,
                                direction: TrafficDirection = .outgoing, at: Date = now, count: Int = 1) -> Connection {
        let geo = country.map { GeoLocation(city: "", country: $0, countryCode: $0, latitude: 0, longitude: 0) }
        return Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp, geo: geo), direction: direction, connectionCount: count,
                          firstSeen: at, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: ""))
    }

    private static func report(_ connections: [Connection], app: AppIdentity = app, facts: NewAppReport.ProgramFacts = [],
                               known: (Connection) -> NewAppReport.Known = { _ in .init() }) -> NewAppReport {
        NewAppReport(watch: NewAppWatch(app: app, started: now.addingTimeInterval(-60), days: 1), connections: connections, trackers: trackers, facts: facts, known: known)
    }

    @Test func aTrackerStandsApartFromTheDomainItIsPartOf() throws {
        let report = Self.report([Self.contact("api.example.com", count: 5), Self.contact("cdn.example.com"), Self.contact("eu.stats.example.com")])
        #expect(report.servers.map(\.matcher) == [.domain("stats.example.com"), .domain("example.com")])
        #expect(report.servers.map(\.advice) == [.block, .allow])
        #expect(report.servers.last?.connections.count == 2 && report.servers.last?.connectionCount == 6)
        #expect(report.servers.first?.reasons == ["Known tracker: Pixel (Adco)"])
    }

    @Test func aNeededServiceIsNotBlocked() {
        #expect(Self.report([Self.contact("push.example.org")]).servers.map(\.advice) == [.allow])
    }

    @Test func doubtsAreAskedAboutAndSaidWhy() throws {
        let report = Self.report([Self.contact(nil, ip: "198.51.100.4"), Self.contact("old.example.net", port: 80), Self.contact("far.example.io", country: "KP")])
        #expect(report.servers.allSatisfy { $0.advice == .ask && !$0.reasons.isEmpty })
        #expect(try #require(report.servers.first { $0.title == "198.51.100.4" }).matcher == .cidr(try #require(CIDR("198.51.100.4"))))
    }

    @Test func theLocalNetworkNeedsNoNameButIncomingIsAskedAbout() {
        let report = Self.report([Self.contact(nil, ip: "192.168.1.9", port: 80), Self.contact(nil, ip: "192.168.1.8", direction: .incoming)])
        #expect(report.servers.first { $0.direction == .outgoing }?.advice == .allow)
        #expect(report.servers.first { $0.direction == .incoming }?.advice == .ask)
        #expect(report.servers.first { $0.direction == .incoming }?.matcher == .network(.localNetwork))
    }

    @Test func oneListedHostLeavesTheRestOfItsDomain() throws {
        let report = Self.report([Self.contact("api.example.com"), Self.contact("ads.example.com"), Self.contact("example.com")]) { c in
            c.endpoint.host == "api.example.com" ? .init() : .init(facts: .listed)
        }
        #expect(report.servers.map(\.matcher).contains(.host("ads.example.com")) && report.servers.map(\.matcher).contains(.host("example.com")))
        #expect(report.servers.first { $0.matcher == .domain("example.com") }?.advice == .allow)
        #expect(Set(report.servers.map(\.id)).count == 3)
    }

    @Test func aKnownProgramCountsOnlyFromTheStart() throws {
        var c = Self.contact("api.example.com", count: 100)
        (c.bytesSent, c.bytesReceived) = (4_000, 900)
        var watch = NewAppWatch(app: Self.app, started: Self.now.addingTimeInterval(-60), days: 1)
        watch.before = [c.id: .init(c)]
        c.bytesSent += 10; c.connectionCount += 2
        let server = try #require(NewAppReport(watch: watch, connections: [c], trackers: Self.trackers).servers.first)
        #expect(server.bytesSent == 10 && server.bytesReceived == 0 && server.connectionCount == 2)
    }

    @Test func waitingReportsDoNotStopTheWatching() {
        var ledger = NewAppLedger()
        func program(_ n: Int) -> AppIdentity { AppIdentity(name: "P\(n)", bundleID: "com.example.p\(n)", path: "/P\(n)", signing: .adHoc) }
        for n in 0..<60 { _ = ledger.watch(program(n), from: Self.now, days: 1) }
        let full = ledger.watch(program(60), from: Self.now, days: 1)
        ledger.update(program(0).id) { $0.isReady = true }
        let after = ledger.watch(program(60), from: Self.now, days: 1)
        #expect(!full && after)
    }

    @Test func whatTheCallerKnowsCounts() {
        let report = Self.report([Self.contact("a.example.com"), Self.contact("b.example.net")]) { c in
            c.endpoint.host == "a.example.com" ? .init(facts: .malicious, reasons: ["Service: malicious"]) : .init(facts: .finding, reasons: ["Finding"])
        }
        #expect(report.servers.map(\.advice) == [.block, .ask])
    }

    @Test func nothingIsAllowedForAnUnsignedProgramAndAllIsBlockedForAHostileOne() {
        let unsigned = AppIdentity(name: "tool", bundleID: nil, path: "/tmp/tool", signing: .adHoc)
        let plain = Self.report([Self.contact("api.example.com", app: unsigned)], app: unsigned)
        #expect(plain.advice == .ask && plain.servers.map(\.advice) == [.ask] && plain.rest == .ask)
        let hostile = Self.report([Self.contact("api.example.com")], facts: .hostile)
        #expect(hostile.advice == .block && hostile.servers.map(\.advice) == [.block] && hostile.rest == .block)
    }

    @Test func otherProgramsAndEarlierConnectionsAreLeftOut() {
        let other = AppIdentity(name: "Other", bundleID: "com.example.other", path: "/Applications/Other.app/Contents/MacOS/Other", signing: .developer("Example"))
        #expect(Self.report([Self.contact("a.example.com", app: other), Self.contact("b.example.com", at: Self.now.addingTimeInterval(-3_600))]).servers.isEmpty)
    }

    @Test func aBrowserGoesAnywhere() {
        let browser = AppIdentity(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", signing: .apple)
        #expect(Self.report([Self.contact("a.example.com", app: browser)], app: browser).rest == .allow)
    }

    @Test func telemetryOfTheDeveloperIsBlockedForThatDeveloperOnly() throws {
        let service = try #require(ServiceCatalog.all.first { $0.category == .telemetry && $0.developer != nil })
        let developer = try #require(service.developer)
        let host = try #require(service.hosts.first ?? service.domains.first)
        let own = AppIdentity(name: "Own", bundleID: "com.example.own", path: "/Applications/Own.app/Contents/MacOS/Own", signing: .developer(developer.name, team: developer.teamID))
        #expect(Self.report([Self.contact(host, app: own)], app: own).servers.first?.advice == .block)
        #expect(Self.report([Self.contact(host)]).servers.first?.reasons.contains { $0.hasPrefix("Telemetry") } == false)
    }


    @Test func aYoungHistoryTakesOnlyWhatWasInstalledSince() {
        var ledger = NewAppLedger()
        #expect(ledger.isNew(at: Self.now) { nil })
        ledger.historyBegins(at: Self.now)
        let later = Self.now.addingTimeInterval(2 * Self.day)
        #expect(!ledger.isNew(at: later) { Self.now.addingTimeInterval(-Self.day) })
        #expect(!ledger.isNew(at: later) { nil })
        #expect(ledger.isNew(at: later) { Self.now.addingTimeInterval(Self.day) })
        #expect(ledger.isNew(at: Self.now.addingTimeInterval(8 * Self.day)) { nil })
    }

    @Test(arguments: NewAppLedger.days) func isDueAfterTheChosenDays(days: Int) {
        var ledger = NewAppLedger()
        let first = ledger.watch(Self.app, from: Self.now, days: days), again = ledger.watch(Self.app, from: Self.now, days: days)
        #expect(first && !again)
        let end = Self.now.addingTimeInterval(Double(days) * Self.day)
        #expect(ledger.due(at: end.addingTimeInterval(-1)).isEmpty && ledger.due(at: end).map(\.id) == [Self.app.id])
    }

    @Test func survivesBeingSaved() throws {
        var ledger = NewAppLedger()
        ledger.historyBegins(at: Self.now)
        _ = ledger.watch(Self.app, from: Self.now, days: 7)
        ledger.update(Self.app.id) { $0.ruleID = UUID(); $0.isReady = true }
        #expect(try JSONDecoder().decode(NewAppLedger.self, from: JSONEncoder().encode(ledger)) == ledger)
    }
}
