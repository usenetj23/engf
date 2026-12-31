import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("New app reports") struct NewAppModelTests {
    private static let app = AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/bin/ls", signing: .developer("Example", team: "ABCDE12345"))

    private func model(_ change: (inout AppSettings) -> Void = { _ in }) throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: CachedRuleEvaluator())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.updateSettings { $0.newAppReportDays = 1; $0.notificationsEnabled = true; change(&$0) }
        m.trackerCatalog = TrackerCatalog(version: 1, trackers: [.init(name: "Pixel", company: "Adco", category: .advertising, domains: ["stats.fresh.example"])])
        return m
    }

    private func connect(_ m: AppModel, _ host: String = "api.fresh.example", app: AppIdentity = app) {
        m.handle(.opened(T.flow(app, host: host, ip: "203.0.113.1")))
        m.refreshConnections()
    }

    private func request(_ host: String, app: AppIdentity = app) -> ConnectionRequest {
        ConnectionRequest(app: app, endpoint: Endpoint(host: host, ip: "203.0.113.1", port: 443, transport: .tcp), direction: .outgoing, interface: .wifi)
    }

    private func pass(_ m: AppModel, days: Double) {
        let later = Date().addingTimeInterval(days * 86_400)
        m.clock = { later }
        m.finishNewAppWatches(now: later)
    }

    @Test func theReportNamesPlacesAndPortsAsTheNetworkMonitorDoes() {
        func connection(_ port: UInt16, _ transport: TransportProtocol, _ geo: GeoLocation?) -> Connection {
            Connection(id: "\(port)\(transport)", app: Self.app, endpoint: Endpoint(host: "a.example", ip: "203.0.113.1", port: port, transport: transport, geo: geo),
                       direction: .outgoing, interface: .wifi, state: .closed, firstSeen: Date(), lastSeen: Date(),
                       verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        }
        let zurich = GeoLocation(city: "Zurich", country: "Switzerland", countryCode: "CH", latitude: 47, longitude: 8)
        let poland = GeoLocation(country: "Poland", countryCode: "PL", latitude: 52, longitude: 19)
        let web = connection(443, .tcp, zurich), quic = connection(443, .udp, poland), odd = connection(8123, .tcp, .local)
        #expect(PortServices.list([odd, quic, web, web]) == "https (443 TCP), https (443 UDP), 8123 TCP")
        #expect(GroupLocation.countryCodes(of: [web, quic, odd]) == ["CH", "PL"])
        #expect(GroupLocation.text(for: [web], groupedByCountry: false) == "Zurich, CH")
        #expect(GroupLocation.text(for: [quic], groupedByCountry: false) == "Poland")
        #expect(GroupLocation.text(for: [web, quic], groupedByCountry: false) == "2 countries")
    }

    @Test func aFirstConnectionStartsTheWatchingAndASecondDoesNot() throws {
        let m = try model()
        connect(m)
        #expect(m.newApps.watches.map(\.id) == [Self.app.id] && m.rules.isEmpty)
        #expect(m.dismissNewApp(Self.app.id))
        connect(m, "cdn.fresh.example")
        #expect(m.newApps.watches.isEmpty, "it is in the history now")
    }

    @Test func systemSoftwareAndASwitchedOffReportAreLeftAlone() throws {
        let m = try model()
        connect(m, app: AppIdentity(name: "trustd", bundleID: nil, path: "/usr/libexec/trustd", signing: .apple))
        #expect(m.newApps.watches.isEmpty)
        let off = try model { $0.newAppReportDays = 0 }
        connect(off)
        #expect(off.newApps.watches.isEmpty)
    }

    @Test func theReportComesAfterTheTimeWithANotification() throws {
        let m = try model()
        var posted: [String] = []
        m.postNotification = { title, _, category in if category == AppModel.newAppCategory { posted.append(title) } }
        connect(m)
        pass(m, days: 0.9)
        #expect(m.newApps.watches.first?.isReady == false && posted.isEmpty)
        pass(m, days: 1.1)
        #expect(m.newApps.watches.first?.isReady == true && posted == ["Fresh: report ready"] && m.rules.isEmpty)
    }

    @Test func aProgramThatIsGoneHasNoReport() throws {
        let m = try model()
        connect(m, app: AppIdentity(name: "Gone", bundleID: nil, path: "/nonexistent/gone", signing: .adHoc))
        pass(m, days: 2)
        #expect(m.newApps.watches.isEmpty)
    }


    @Test func isLetThroughOnlyWhenChosenAndOnlyForTheTime() throws {
        let m = try model { $0.newAppsLetThrough = true }
        connect(m)
        let rule = try #require(m.rules.first)
        #expect(m.rules.count == 1 && rule.action == .allow && rule.condition.app == .app(Self.app.ref()))
        #expect(rule.lifetime == .until(try #require(m.newApps.watches.first).ends))
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
        #expect(m.evaluate(request("api.fresh.example", app: T.slack))?.action != .allow)
        pass(m, days: 2)
        #expect(m.rules.isEmpty)
    }

    @Test func aDenyRuleForAServerStillHolds() throws {
        let m = try model { $0.newAppsLetThrough = true }
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("bad.example"), direction: .outgoing), groupID: group.id))
        connect(m)
        #expect(m.evaluate(request("www.bad.example"))?.action == .deny)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
    }

    private nonisolated static let wideBlocks: [RuleCondition] = [
        RuleCondition(app: .any, server: .any, direction: .outgoing, geo: .countries(["RU"])),
        RuleCondition(app: .developer(DeveloperRef(teamID: "ABCDE12345", name: "Example")), server: .any, direction: .outgoing),
        RuleCondition(app: .any, server: .any, transport: .udp, direction: .outgoing),
        RuleCondition(app: .any, server: .any, port: .range(1, 1000), direction: .outgoing),
    ]

    @Test(arguments: wideBlocks, [false, true]) func neverPassesOverABlockThatNamesNoServer(condition: RuleCondition, isLater: Bool) throws {
        let m = try model { $0.newAppsLetThrough = true }
        let block = Rule(action: .deny, condition: condition, groupID: try #require(m.defaultGroup).id)
        if !isLater { m.addRule(block) }
        connect(m)
        #expect((m.newApps.watches.first?.ruleID != nil) == isLater)
        if isLater { m.addRule(block) }
        #expect(m.newApps.watches.first?.ruleID == nil && m.rules.map(\.id) == [block.id], "watched on, and filtered as usual")
    }

    @Test func neverPassesOverABlockThatCoversHelpersOrOneUnlessAllowed() throws {
        var helpers = Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref()), direction: .outgoing), groupID: UUID())
        helpers.coversHelpers = true
        var unless = Rule(action: .ask, condition: RuleCondition(), groupID: UUID())
        unless.blocksUnlessAllowed = true
        for var rule in [helpers, unless] {
            for isOrdered in [false, true] {
                let m = try model { $0.newAppsLetThrough = true }
                rule.groupID = try #require(m.defaultGroup).id
                m.addRule(rule)
                if isOrdered { m.setTopToBottom(true, by: .app) }
                connect(m)
                #expect(m.evaluate(request("api.fresh.example"))?.action != .allow || (isOrdered && rule.action == .deny))
            }
        }
    }

    @Test func aBlockOfAnotherProgramDoesNotEndIt() throws {
        let m = try model { $0.newAppsLetThrough = true }
        connect(m)
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: try #require(m.defaultGroup).id))
        #expect(m.newApps.watches.first?.ruleID != nil)
    }

    @Test func theComingBlockCannotBeAvoidedBehindTheLock() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        try #require(m.isSettingsLocked)
        #expect(!m.dismissNewApp(Self.app.id))
        m.forgetNewApps()
        pass(m, days: 2)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    @Test func aProgramAwayWhenItsTimeEndsIsBlockedAllTheSame() throws {
        let m = try model { $0.newAppsHeld = true }
        let away = AppIdentity(name: "Away", bundleID: nil, path: "/Volumes/Away/tool", signing: CodeSigning(kind: .adHoc, cdhash: "aa"))
        connect(m, app: away)
        pass(m, days: 2)
        var rebuilt = away
        rebuilt.signing.cdhash = "bb"
        #expect(m.evaluate(request("api.fresh.example", app: rebuilt))?.action == .deny, "its next build too")
    }

    @Test func theBlockHoldsInEveryProfile() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        pass(m, days: 2)
        let group = try #require(m.rules.first).groupID
        #expect(group == NewAppLedger.group.id && !m.profiles.isEmpty && m.profiles.allSatisfy { $0.enabledGroupIDs.contains(group) })
    }

    @Test func reportsTurnedOffBlockNothing() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        m.updateSettings { $0.newAppReportDays = 0 }
        pass(m, days: 2)
        #expect(m.rules.isEmpty)
    }

    @Test func undoTakesAWholeReportBack() throws {
        let m = try model()
        let first = try add(m, .allow, .app(T.slack.ref()), .domain("first.example"))
        let second = try add(m, .allow, .app(T.slack.ref()), .domain("second.example"))
        for n in 0..<15 { connect(m, "api.site\(n).example") }
        pass(m, days: 2)
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        #expect(m.applyNewAppReport(report, answers: all(report, .allow), rest: .block))
        #expect(m.rules.count > 15)
        m.undoRuleChange()
        #expect(m.rules.map(\.id) == [first, second])
        m.undoRuleChange()
        #expect(m.rules.map(\.id) == [first], "the steps before it are still there")
    }

    @Test func aHiddenProgramHasNoReport() throws {
        let m = try model()
        connect(m)
        m.hideConnections(of: Self.app)
        #expect(m.newApps.watches.isEmpty)
    }

    @Test func aReportReadyLateStillWaitsItsTime() throws {
        let m = try model()
        connect(m)
        pass(m, days: 50)
        pass(m, days: 51)
        #expect(m.newApps.watches.count == 1)
        pass(m, days: 81)
        #expect(m.newApps.watches.isEmpty)
    }

    @Test func aBlockNeverEndsByItself() throws {
        let m = try model { $0.newAppsHeld = true }
        let away = AppIdentity(name: "Away", bundleID: nil, path: "/Volumes/Away/tool", signing: .adHoc)
        connect(m, app: away)
        pass(m, days: 2)
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.clearHistory()
        pass(m, days: 90)
        #expect(m.evaluate(request("api.fresh.example", app: away))?.action == .deny)
    }

    @Test func blockUnlessAllowedTurnedOnLaterEndsLettingThroughTopToBottom() throws {
        let m = try model { $0.newAppsLetThrough = true }
        var everything = Rule(action: .ask, condition: RuleCondition(), groupID: try #require(m.defaultGroup).id)
        m.addRule(everything)
        m.setTopToBottom(true, by: .app)
        connect(m)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
        everything.blocksUnlessAllowed = true
        m.updateRule(everything)
        #expect(m.evaluate(request("api.fresh.example"))?.action != .allow)
    }

    @Test func redoAnswersTheReportAgain() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        #expect(m.applyNewAppReport(report, answers: all(report, .allow), rest: .ask))
        m.undoRuleChange()
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny && m.newApps.watches.count == 1)
        m.redoRuleChange()
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow && m.newApps.watches.isEmpty)
    }

    @Test func aProfileThatComesLaterHasTheBlockToo() throws {
        let (m, _) = try ready { $0.newAppsHeld = true }
        var other = try #require(m.profiles.first)
        (other.id, other.name, other.enabledGroupIDs) = (UUID(), "From another Mac", [])
        m.profiles.append(other)
        m.keepBlocksInEveryProfile()
        #expect(m.profiles.allSatisfy { $0.enabledGroupIDs.contains(NewAppLedger.group.id) })
    }

    @Test func aReportNobodyAnsweredGoesUnlessItBlocks() throws {
        for holds in [false, true] {
            let m = try model { $0.newAppsHeld = holds }
            connect(m)
            pass(m, days: 2)
            pass(m, days: 40)
            #expect(m.newApps.watches.isEmpty != holds)
        }
    }

    @Test func theAIIsNotToldTheHomeFolder() throws {
        let (_, report) = try ready()
        var named = report
        named.reasons = ["Another program uses the same identifier: \(NSHomeDirectory())/tool"]
        #expect(!AppModel.facts(named).contains(NSHomeDirectory()) && AppModel.facts(named).contains("~/tool"))
    }

    @Test func aProgramWithARuleOfItsOwnIsNotLetThrough() throws {
        let m = try model { $0.newAppsLetThrough = true }
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .ask, condition: RuleCondition(app: .app(Self.app.ref())), groupID: group.id))
        connect(m)
        #expect(m.rules.count == 1 && m.newApps.watches.first?.ruleID == nil)
    }

    @Test func fromTopToBottomItStandsAboveTheCatchAllButNeverAboveABlock() throws {
        func ordered(blockLast: Bool) throws -> AppModel {
            let m = try model { $0.newAppsLetThrough = true }
            let group = try #require(m.defaultGroup)
            let block = Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("bad.example"), direction: .outgoing), groupID: group.id)
            let everything = Rule(action: .ask, condition: RuleCondition(), groupID: group.id)
            for rule in [block, everything] { m.addRule(rule) }
            m.setTopToBottom(true, by: .app)
            if blockLast { m.moveInOrder([everything.id], before: block.id, separator: nil, by: .app) }
            connect(m)
            return m
        }
        let safe = try ordered(blockLast: false)
        #expect(safe.evaluate(request("api.fresh.example"))?.action == .allow)
        #expect(safe.evaluate(request("www.bad.example"))?.action == .deny)
        let unsafe = try ordered(blockLast: true)
        #expect(unsafe.newApps.watches.first?.ruleID == nil && unsafe.rules.count == 2, "the block below would no longer be reached")
    }

    @Test func theFirstHeldConnectionIsAnsweredUnlessSuspicious() throws {
        let m = try model { $0.newAppsLetThrough = true }
        var alert = PendingAlert(app: Self.app, endpoint: Endpoint(host: "api.fresh.example", ip: "203.0.113.1", port: 443, transport: .tcp))
        m.watchIfNew(Self.app, since: Date())
        #expect(m.isLetThroughWhileWatched(alert))
        alert.suspicion = .signatureInvalid
        #expect(!m.isLetThroughWhileWatched(alert))
    }


    private func ready(_ change: (inout AppSettings) -> Void = { _ in }) throws -> (AppModel, NewAppReport) {
        let m = try model(change)
        connect(m)
        connect(m, "stats.fresh.example")
        pass(m, days: 2)
        return (m, m.newAppReport(try #require(m.newApps.watches.first)))
    }

    @Test func suggestionsBecomeRulesOnlyWhenApplied() throws {
        let (m, report) = try ready()
        #expect(m.rules.isEmpty && report.servers.map(\.advice) == [.block, .allow])
        #expect(m.applyNewAppReport(report, answers: [:], rest: report.rest))
        #expect(m.rules.map(\.action) == [.deny, .allow] && m.newApps.watches.isEmpty)
        #expect(m.evaluate(request("stats.fresh.example"))?.action == .deny)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
        #expect(m.evaluate(request("elsewhere.example"))?.isExplicit == false)
    }

    @Test(arguments: [false, true]) func theRestIsBlockedBelowWhatIsAllowed(topToBottom: Bool) throws {
        let (m, report) = try ready()
        if topToBottom {
            m.addRule(Rule(action: .ask, condition: RuleCondition(), groupID: try #require(m.defaultGroup).id))
            m.setTopToBottom(true, by: .app)
        }
        #expect(m.applyNewAppReport(report, answers: [:], rest: .block))
        #expect(m.evaluate(request("stats.fresh.example"))?.action == .deny)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
        #expect(m.evaluate(request("elsewhere.example"))?.action == .deny)
    }

    @Test func anAskedServerIsStillAskedWhenTheRestIsBlocked() throws {
        let (m, report) = try ready()
        let api = try #require(report.servers.first { $0.title == "fresh.example" })
        #expect(m.applyNewAppReport(report, answers: [api.id: .ask], rest: .block))
        #expect(m.evaluate(request("api.fresh.example"))?.action == .ask)
    }

    @Test func holdsTheProgramUntilTheAnswer() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny)
        #expect(m.applyNewAppReport(report, answers: [:], rest: .ask))
        #expect(m.evaluate(request("api.fresh.example"))?.action == .allow)
    }

    @Test func lockedSettingsKeepTheProgramHeld() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(!m.applyNewAppReport(report, answers: [:], rest: .ask) && !m.dismissNewApp(report.watch.id))
        #expect(m.rules.count == 1 && m.newApps.watches.count == 1)
    }

    @Test func lockedSettingsRefuseSuggestionsThatAllow() throws {
        let (m, report) = try ready()
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(!m.applyNewAppReport(report, answers: [:], rest: .ask))
        #expect(m.rules.isEmpty && m.newApps.watches.count == 1)
        let blocked = Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, NewAppReport.Advice.block) })
        #expect(m.applyNewAppReport(report, answers: blocked, rest: .block) && m.rules.allSatisfy { $0.action == .deny })
    }

    @Test func aBadAnswerFromAServiceChangesTheSuggestion() throws {
        let (m, report) = try ready()
        m.threatVerdicts["203.0.113.1"] = ThreatIntelVerdict(ip: "203.0.113.1", provider: .abuseipdb, status: .malicious, score: 90, detail: "")
        #expect(m.newAppReport(report.watch).servers.map(\.advice) == [.block, .block])
    }

    private func signedProgram(host: String, ip: String) throws -> (AppModel, NewAppWatch) {
        let m = try model()
        var signed = T.slack
        (signed.bundleID, signed.path) = ("com.example.signed", "/Applications/Signed.app/Contents/MacOS/Signed")
        m.handle(.opened(T.flow(signed, host: host, ip: ip)))
        m.refreshConnections()
        return (m, try #require(m.newApps.watches.first))
    }

    @Test(arguments: [("www.fresh.example", "151.101.1.1", ThreatIntelProvider.abuseipdb, "", NewAppReport.Advice.allow), ("www.fresh.example", "151.101.1.1", .otx, "", .allow),
                      ("www.fresh.example", "203.0.113.1", .abuseipdb, "confidence 90%, Content Delivery Network", .allow),
                      ("www.fresh.example", "203.0.113.1", .opencti, "score 95: Cobalt Strike, fake CDN domain", .block),
                      ("www.fresh.example", "203.0.113.1", .otx, "5 pulses: Malware CDN infrastructure", .ask),
                      ("www.fresh.example", "203.0.113.1", .otx, "", .ask), ("www.fresh.example", "203.0.113.1", .abuseipdb, "", .block),
                      ("ec2-203-0-113-1.eu-central-1.compute.amazonaws.com", "203.0.113.1", .abuseipdb, "", .block)])
    func whatIsSaidOfASharedAddressIsNotAboutTheSite(host: String, ip: String, provider: ThreatIntelProvider, detail: String, advice: NewAppReport.Advice) throws {
        let (m, watch) = try signedProgram(host: host, ip: ip)
        #expect(m.newAppReport(watch).servers.first?.advice == .allow)
        m.threatVerdicts[ip] = ThreatIntelVerdict(ip: ip, provider: provider, status: .malicious, score: 90, detail: detail)
        let server = try #require(m.newAppReport(watch).servers.first)
        #expect(server.advice == advice)
        #expect(server.reasons.contains("\(provider.title): malicious" + (advice == .allow ? ", but many sites share this address" : "")))
    }

    @Test(arguments: [("151.101.1.1", NewAppReport.Advice.allow), ("203.0.113.1", .block)])
    func virusTotalOnASharedAddressIsShownAndCountsForNothing(ip: String, advice: NewAppReport.Advice) throws {
        let (m, watch) = try signedProgram(host: "www.fresh.example", ip: ip)
        var report = VirusTotalReport(target: .address(ip), found: true)
        report.malicious = 5
        m.virusTotalReports[ip] = report
        let server = try #require(m.newAppReport(watch).servers.first)
        #expect(server.advice == advice && server.reasons.contains { $0.hasPrefix("VirusTotal: 5 engines flag \(ip)") && $0.hasSuffix("share this address") == (advice == .allow) })
    }

    @Test(arguments: [("151.101.1.1", ThreatIntelProvider.abuseipdb, nil, true), ("203.0.113.1", .abuseipdb, RuleAction.deny, false), ("203.0.113.1", .otx, .deny, false)] as [(String, ThreatIntelProvider, RuleAction?, Bool)])
    func anAlertShowsASharedReputationWithoutCountingIt(ip: String, provider: ThreatIntelProvider, action: RuleAction?, isShared: Bool) throws {
        let m = try model()
        m.threatVerdicts[ip] = ThreatIntelVerdict(ip: ip, provider: provider, status: .malicious, score: 90, detail: "")
        m.addRule(Rule(action: .allow, condition: RuleCondition(app: .any, server: .domain("other.example"), port: .single(443)), groupID: try #require(m.defaultGroup).id))
        let advice = m.alertInsight(for: PendingAlert(app: T.slack, endpoint: Endpoint(host: "www.fresh.example", ip: ip, port: 443, transport: .tcp))).advice
        #expect(advice.recommendation == action && (advice.reasons.first == "The address has a bad reputation, but many sites share it") == isShared)
        #expect(advice.reasons.contains("The address has a malicious reputation") == (provider == .abuseipdb && !isShared))
    }

    @Test(arguments: [1, 25, 26, 40]) func asksAboutEachAddressOnceAndNoMoreThanTheLimit(count: Int) throws {
        let m = try model()
        for n in 1...count { m.handle(.opened(T.flow(Self.app, host: "h\(n).fresh.example", ip: "8.8.4.\(n)"))) }
        m.refreshConnections()
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        m.updateSettings { $0.threatIntelProvider = .abuseipdb; $0.threatIntelAPIKey = "main" }
        let first = m.uncheckedAddresses(of: report)
        #expect(m.features.reputation && first.count == min(count, 25) && Set(first).count == first.count)
        let address = try #require(first.first)
        m.reputationAnswers[address] = [.abuseipdb: ThreatIntelVerdict(ip: address, provider: .abuseipdb, status: .clean, score: 0, detail: "")]
        #expect(!m.uncheckedAddresses(of: report).contains(address))
    }

    @Test func aFailedCheckKeepsTheBadAnswer() throws {
        let (m, report) = try ready()
        m.threatVerdicts["203.0.113.1"] = ThreatIntelVerdict(ip: "203.0.113.1", provider: .abuseipdb, status: .malicious, score: 90, detail: "")
        m.reputationAnswers["203.0.113.1"] = [.abuseipdb: ThreatIntelVerdict(ip: "203.0.113.1", provider: .abuseipdb, status: .error, score: 0, detail: "")]
        #expect(m.newAppReport(report.watch).servers.allSatisfy { $0.advice == .block })
    }

    private func allowInAlert(_ m: AppModel, _ action: RuleAction = .allow) throws {
        m.addRule(Rule(action: action, condition: RuleCondition(app: .app(Self.app.ref()), server: .domain("fresh.example"), port: .single(443), transport: .tcp, direction: .outgoing),
                       groupID: try #require(m.defaultGroup).id))
    }

    @Test(arguments: [false, true]) func theReportDecidesOverAnEarlierAnswer(topToBottom: Bool) throws {
        for (earlier, chosen) in [(RuleAction.allow, NewAppReport.Advice.block), (.allow, .ask), (.deny, .allow), (.deny, .ask)] {
            let (m, report) = try ready()
            try allowInAlert(m, earlier)
            if topToBottom { m.setTopToBottom(true, by: .app) }
            let answers = Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, $0.title == "stats.fresh.example" ? .block : chosen) })
            #expect(m.applyNewAppReport(report, answers: answers, rest: .ask))
            #expect(m.evaluate(request("api.fresh.example"))?.action == chosen.action, "\(earlier) then \(chosen)")
            #expect(m.evaluate(request("stats.fresh.example"))?.action == .deny)
        }
    }

    @Test func holdingBeatsWhatAnAlertAllowed() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        try allowInAlert(m)
        pass(m, days: 2)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    @Test func clearingTheHistoryBehindTheLockKeepsTheBlock() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.clearHistory()
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny && m.newApps[report.watch.id]?.isReady == true)
    }

    @Test func aTemporarySectionAboveABlockIsNoPlaceToLetThrough() throws {
        let m = try model { $0.newAppsLetThrough = true }
        let group = try #require(m.defaultGroup)
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("bad.example"), direction: .outgoing), groupID: group.id))
        m.addRule(Rule(action: .ask, condition: RuleCondition(), groupID: group.id))
        m.setTopToBottom(true, by: .app)
        m.addAutomaticSeparator(.temporary)
        connect(m)
        #expect(m.rules.count == 2 && m.newApps.watches.first?.ruleID == nil)
        #expect(m.evaluate(request("www.bad.example"))?.action == .deny)
    }

    @Test(arguments: [false, true]) func aHeldProgramsReportStillKnowsWhatIsDenied(topToBottom: Bool) throws {
        let m = try model { $0.newAppsHeld = true }
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("api.fresh.example"), direction: .outgoing), groupID: try #require(m.defaultGroup).id))
        if topToBottom { m.setTopToBottom(true, by: .app) }
        connect(m)
        pass(m, days: 2)
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        #expect(report.watch.ruleID != nil && report.servers.map(\.advice) == [.block])
    }

    @Test func turningTheOptionOffEndsWhatItAllowed() throws {
        for change in [{ $0.newAppsLetThrough = false }, { $0.newAppReportDays = 0 }] as [(inout AppSettings) -> Void] {
            let m = try model { $0.newAppsLetThrough = true }
            connect(m)
            #expect(m.rules.count == 1)
            m.updateSettings(change)
            #expect(m.rules.isEmpty && m.newApps.watches.first?.ruleID == nil && m.newApps.watches.count == 1)
        }
    }

    @Test func aMovedProgramKeepsItsReport() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m, app: AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/private/var/folders/gone/ls", signing: Self.app.signing))
        connect(m, "cdn.fresh.example")
        pass(m, days: 2)
        #expect(m.newApps.watches.first?.isReady == true && m.newApps.watches.first?.app.path == "/bin/ls" && m.rules.count == 1)
    }

    @Test func aBlockThatComesBackHasAReportAgain() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        let hold = try #require(m.rules.first)
        #expect(m.applyNewAppReport(report, answers: [:], rest: .ask) && m.newApps.watches.isEmpty)
        m.addRule(hold)
        m.reconcileNewAppRules()
        #expect(m.newApps.watches.map(\.ruleID) == [hold.id] && m.newApps.watches.first?.isReady == true)
        m.deleteRules([hold.id], by: .app)
        m.reconcileNewAppRules()
        let again = try #require(m.newApps.watches.first?.ruleID)
        #expect(m.rule(id: again)?.action == .deny)
        m.deleteRules([again])
        m.reconcileNewAppRules()
        #expect(m.rule(id: again) == nil && m.newApps.watches.first?.ruleID == nil && !m.rules.contains { $0.notes == AppModel.holdNote })
    }

    private func holds(_ m: AppModel) -> [UUID] { m.rules.filter { $0.notes == AppModel.holdNote }.map(\.id) }

    @Test func aBlockDeletedByHandStaysDeleted() throws {
        let (m, _) = try ready { $0.newAppsHeld = true }
        #expect(m.deleteRule(try #require(holds(m).first)))
        m.reconcileNewAppRules()
        #expect(holds(m).isEmpty)
        let (other, _) = try ready { $0.newAppsHeld = true }
        #expect(other.deleteGroup(try #require(other.rules.first).groupID))
        other.reconcileNewAppRules()
        #expect(holds(other).isEmpty)
    }

    @Test func oneBlockRemainsAfterUndoAndRedo() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        let first = try #require(m.rules.first)
        m.deleteRules([first.id], by: .app)
        m.reconcileNewAppRules()
        m.addRule(first)
        m.reconcileNewAppRules()
        #expect(holds(m).count == 1 && m.newApps.watches.map(\.ruleID) == holds(m))
        #expect(m.dismissNewApp(report.watch.id) && m.rules.isEmpty)
    }

    @Test(arguments: [true, false]) func aNoteAloneNeverCostsARule(isWatched: Bool) throws {
        for note in [AppModel.holdNote, AppModel.watchNote] {
            let m = try isWatched ? ready { $0.newAppsHeld = true }.0 : model()
            let group = try #require(m.defaultGroup).id
            let ref = Self.app.ref()
            for (action, server, port) in [(RuleAction.deny, ServerMatcher.host("a.example"), PortMatcher.any), (.deny, .host("b.example"), .any), (.deny, .any, .single(22)),
                                           (.deny, .any, .any), (.allow, .host("c.example"), .any), (.allow, .any, .any)] {
                m.addRule(Rule(notes: note, action: action, condition: RuleCondition(app: .app(ref), server: server, port: port, direction: .both), groupID: group))
            }
            let mine = Set(m.rules.filter { $0.groupID == group }.map(\.id))
            m.reconcileNewAppRules()
            #expect(mine.count == 6 && mine.isSubset(of: m.rules.map(\.id)))
            #expect(Set(m.newApps.watches.compactMap(\.ruleID)).isDisjoint(with: mine), "answering the report would delete it")
        }
    }

    @Test func aBlockTheUserChangedIsNotReplaced() throws {
        let (m, _) = try ready { $0.newAppsHeld = true }
        let made = try #require(m.rules.first)
        var own = made
        own.condition.server = .host("a.example")
        m.updateRule(own)
        var back = made
        back.id = UUID()
        m.addRule(back)
        m.reconcileNewAppRules()
        #expect(m.rule(id: own.id) != nil && m.newApps.watches.map(\.ruleID) == [back.id])
    }

    @Test func suggestedAsksLeaveEarlierAnswersAndAChosenOneCanBeAnswered() throws {
        let unsigned = AppIdentity(name: "Fresh", bundleID: nil, path: "/bin/ls", signing: .adHoc)
        func made(_ answers: (NewAppReport) -> [String: NewAppReport.Advice]) throws -> AppModel {
            let m = try model()
            connect(m, app: unsigned)
            pass(m, days: 2)
            m.addRule(Rule(action: .allow, condition: RuleCondition(app: .app(unsigned.ref()), server: .domain("fresh.example"), port: .single(443), transport: .tcp, direction: .outgoing),
                           groupID: try #require(m.defaultGroup).id))
            let report = m.newAppReport(try #require(m.newApps.watches.first))
            #expect(report.servers.map(\.advice) == [.ask])
            #expect(m.applyNewAppReport(report, answers: answers(report), rest: .ask))
            return m
        }
        let left = try made { _ in [:] }
        #expect(left.rules.count == 1 && left.evaluate(request("api.fresh.example", app: unsigned))?.action == .allow)
        let chosen = try made { report in Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, .ask) }) }
        #expect(chosen.evaluate(request("api.fresh.example", app: unsigned))?.action == .ask && !chosen.rules.contains(where: \.isPriority))
    }

    @Test func aDenyForOnePortDoesNotCondemnTheServer() throws {
        let m = try model()
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .any, port: .single(443), transport: .udp, direction: .outgoing), groupID: try #require(m.defaultGroup).id))
        var quic = T.flow(Self.app, host: "api.fresh.example", ip: "203.0.113.1")
        quic.endpoint.transport = .udp
        m.handle(.opened(quic))
        connect(m)
        #expect(m.newAppReport(try #require(m.newApps.watches.first)).servers.map(\.advice) == [.allow])
    }

    @Test(arguments: ["monitor", "off", "lockdown"]) func theRulesCountHoweverTheFilterStands(state: String) throws {
        let (m, report) = try ready()
        switch state {
        case "monitor": m.monitorOnly = true
        case "off": m.filterEnabled = false
        default: m.lockdown = true
        }
        #expect(m.applyNewAppReport(report, answers: [:], rest: .ask) && !m.rules.contains(where: \.isPriority))
        let (other, second) = try ready()
        try allowInAlert(other)
        switch state {
        case "monitor": other.monitorOnly = true
        case "off": other.filterEnabled = false
        default: other.lockdown = true
        }
        #expect(other.applyNewAppReport(second, answers: Dictionary(uniqueKeysWithValues: second.servers.map { ($0.id, .block) }), rest: .ask))
        (other.monitorOnly, other.filterEnabled, other.lockdown) = (false, true, false)
        #expect(other.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    private func add(_ m: AppModel, _ action: RuleAction, _ app: AppMatcher, _ server: ServerMatcher, port: PortMatcher = .any, priority: Bool = false) throws -> UUID {
        let group = try #require(m.defaultGroup)
        return try #require(m.addRule(Rule(action: action, condition: RuleCondition(app: app, server: server, port: port, direction: .outgoing),
                                           groupID: group.id, isPriority: priority))).id
    }

    private func all(_ report: NewAppReport, _ advice: NewAppReport.Advice) -> [String: NewAppReport.Advice] {
        Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, advice) })
    }

    @Test(arguments: [false, true]) func suggestionsNeverOpenWhatIsDenied(topToBottom: Bool) throws {
        let (blocked, _) = try ready()
        _ = try add(blocked, .deny, .app(Self.app.ref()), .any)
        if topToBottom { blocked.setTopToBottom(true, by: .app) }
        let whole = blocked.newAppReport(try #require(blocked.newApps.watches.first))
        #expect(whole.servers.allSatisfy { $0.advice == .block })

        let m = try model()
        m.handle(.opened(T.flow(Self.app, host: "api.fresh.example", ip: "203.0.113.1", port: 8443)))
        connect(m)
        pass(m, days: 2)
        _ = try add(m, .deny, .app(Self.app.ref()), .domain("fresh.example"), port: .single(8443))
        if topToBottom { m.setTopToBottom(true, by: .app) }
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        #expect(report.servers.map(\.advice) == [.allow] && m.applyNewAppReport(report, answers: [:], rest: .ask))
        var other = request("api.fresh.example")
        other.port = 8443
        #expect(m.evaluate(other)?.action == .deny && m.evaluate(request("api.fresh.example"))?.action == .allow)
    }

    @Test func aChosenAskKeepsWiderRulesAndSaysWhenItHasNoEffect() throws {
        let (m, report) = try ready()
        let everyone = try add(m, .deny, .any, .host("api.fresh.example"), priority: true)
        #expect(m.applyNewAppReport(report, answers: all(report, .ask), rest: .ask))
        #expect(m.rule(id: everyone) != nil && m.lastError?.title == "Some choices have no effect")
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    @Test func anAskForADomainKeepsTheBlockOfItsBadHost() throws {
        let m = try model()
        connect(m, "cdn.fresh.example")
        m.handle(.opened(T.flow(Self.app, host: "cdn.fresh.example", ip: "203.0.113.9", port: 8443)))
        m.refreshConnections()
        pass(m, days: 2)
        m.threatVerdicts["203.0.113.1"] = ThreatIntelVerdict(ip: "203.0.113.1", provider: .abuseipdb, status: .malicious, score: 90, detail: "")
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        let domain = try #require(report.servers.first { $0.matcher == .domain("fresh.example") })
        #expect(report.servers.count == 2 && m.applyNewAppReport(report, answers: [domain.id: .ask], rest: .ask))
        #expect(m.evaluate(request("cdn.fresh.example"))?.action == .deny)
    }

    @Test func fromTopToBottomTheReportDecidesAlsoWhenMadeInLockdown() throws {
        let (m, report) = try ready()
        try allowInAlert(m)
        _ = try add(m, .allow, .any, .domain("fresh.example"))
        m.setTopToBottom(true, by: .app)
        m.lockdown = true
        #expect(m.applyNewAppReport(report, answers: all(report, .block), rest: .block))
        m.lockdown = false
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny && m.evaluate(request("elsewhere.example"))?.action == .deny)
    }

    @Test func aProgramUpdatedInPlaceIsHeldAsItRunsNow() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        var updated = Self.app
        updated.signing = .developer("Other", team: "ZYXWV98765")
        connect(m, "cdn.fresh.example", app: updated)
        pass(m, days: 2)
        #expect(m.evaluate(request("api.fresh.example", app: updated))?.action == .deny)
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        #expect(report.advice == .ask && report.reasons.contains { $0.hasPrefix("Its signature changed") })
    }

    @Test func rulesThatSayMoreThanAnAnswerAreKept() throws {
        let (m, report) = try ready()
        let group = try #require(m.defaultGroup)
        let both = try #require(m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(Self.app.ref()), server: .domain("fresh.example"), direction: .both), groupID: group.id)))
        #expect(m.applyNewAppReport(report, answers: all(report, .allow), rest: .ask))
        #expect(m.rule(id: both.id) != nil && m.evaluate(request("api.fresh.example"))?.action == .allow)
    }

    @Test(arguments: [NewAppReport.Advice.allow, .block]) func fromTopToBottomANarrowerChoiceStandsAboveItsDomain(domain: NewAppReport.Advice) throws {
        let (m, report) = try ready()
        _ = try add(m, domain == .allow ? .deny : .allow, .any, .domain("fresh.example"), port: .single(443))
        m.setTopToBottom(true, by: .app)
        let narrow: NewAppReport.Advice = domain == .allow ? .block : .allow
        let answers = Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, $0.title == "fresh.example" ? domain : narrow) })
        #expect(m.applyNewAppReport(report, answers: answers, rest: .ask))
        #expect(m.evaluate(request("api.fresh.example"))?.action == domain.action && m.evaluate(request("stats.fresh.example"))?.action == narrow.action)
    }

    @Test func fromTopToBottomASuggestionPassesNoRuleAboutAPort() throws {
        let (m, report) = try ready()
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .any, transport: .tcp, direction: .outgoing), groupID: try #require(m.defaultGroup).id))
        m.setTopToBottom(true, by: .app)
        #expect(m.applyNewAppReport(report, answers: [:], rest: .ask) && m.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    @Test func aSuggestedBlockWithoutEffectIsSaid() throws {
        let (m, report) = try ready()
        _ = try add(m, .allow, .any, .host("stats.fresh.example"), priority: true)
        #expect(m.applyNewAppReport(report, answers: [:], rest: .ask) && m.lastError?.title == "Some choices have no effect")
    }

    @Test func aRuleAboutAVPNIsNotAnEarlierAnswer() throws {
        let (m, report) = try ready()
        var tunnel = Rule(action: .allow, condition: RuleCondition(app: .app(Self.app.ref()), server: .domain("fresh.example"), direction: .outgoing), groupID: try #require(m.defaultGroup).id)
        tunnel.vpn = .required
        #expect(m.addRule(tunnel) != nil && m.applyNewAppReport(report, answers: all(report, .allow), rest: .ask))
        #expect(m.rule(id: tunnel.id)?.vpn == .required)
    }

    @Test func aRuleInASectionWithAScheduleDoesNotStandForTheChoice() throws {
        let (m, report) = try ready()
        let id = try add(m, .deny, .app(Self.app.ref()), .domain("fresh.example"))
        let section = m.addSeparator(name: "Office", color: .orange)
        m.assign([id], toSeparator: section.id, by: .app)
        m.setSchedule(UUID(), ofSeparator: section.id)
        #expect(m.applyNewAppReport(report, answers: all(report, .block), rest: .ask))
        #expect(m.rule(id: id) != nil && m.rules.count { $0.condition.server == .domain("fresh.example") } == 2)
    }

    @Test func aRuleOfAScheduleDoesNotStandForTheChoice() throws {
        let (m, report) = try ready()
        let schedule = UUID()
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(Self.app.ref()), server: .domain("fresh.example"), direction: .outgoing), groupID: try #require(m.defaultGroup).id, scheduleID: schedule))
        #expect(m.applyNewAppReport(report, answers: all(report, .block), rest: .ask))
        #expect(m.rules.contains { $0.condition.server == .domain("fresh.example") && $0.scheduleID == nil && $0.action == .deny })
    }

    @Test func aBlockThatComesBackWhileWatchedBelongsToTheReport() throws {
        let (m, report) = try ready { $0.newAppsHeld = true }
        let hold = try #require(m.rules.first)
        #expect(m.dismissNewApp(report.watch.id))
        m.watch(Self.app, days: 1)
        m.addRule(hold)
        m.reconcileNewAppRules()
        #expect(m.newApps.watches.map(\.ruleID) == [hold.id])
        #expect(m.dismissNewApp(report.watch.id) && m.rules.isEmpty)
    }

    @Test func aRuleThatLetsThroughGoesWithoutItsWatching() throws {
        let m = try model { $0.newAppsLetThrough = true; $0.ruleSyncID = "first" }
        connect(m)
        let rule = try #require(m.rules.first)
        #expect(rule.machineID == "first")
        #expect(m.dismissNewApp(Self.app.id) && m.rules.isEmpty)
        m.addRule(rule)
        m.reconcileNewAppRules()
        #expect(m.rules.isEmpty)
    }

    @Test func anotherProgramWithTheSameIdentifierIsNamedNotMixedIn() throws {
        let m = try model()
        connect(m)
        connect(m, "drop.evil.example", app: AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/tmp/fresh", signing: .adHoc))
        let report = m.newAppReport(try #require(m.newApps.watches.first))
        #expect(!report.servers.contains { $0.title == "evil.example" } && report.advice == .ask)
        #expect(report.reasons.contains("Another program uses the same identifier: /tmp/fresh"))
    }

    @Test func aCopyOfAnotherDeveloperDoesNotTakeThePlace() throws {
        let m = try model { $0.newAppsHeld = true }
        connect(m)
        connect(m, "cdn.fresh.example", app: AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/bin/cat", signing: .adHoc))
        connect(m, "img.fresh.example", app: AppIdentity(name: "Fresh", bundleID: "com.example.fresh", path: "/Volumes/Fresh/ls", signing: Self.app.signing))
        pass(m, days: 2)
        #expect(m.newApps.watches.first?.app.path == "/bin/ls" && m.newApps.watches.first?.isReady == true)
        #expect(m.evaluate(request("api.fresh.example"))?.action == .deny)
    }

    @Test func theFilterHasTheRuleBeforeTheHeldConnectionIsReleased() async throws {
        let backend = OrderBackend()
        let m = AppModel(store: try Store(location: .memory), backend: backend, evaluator: CachedRuleEvaluator(), alertQueue: AlertQueue())
        m.bootstrapDefaults()
        m.isLoaded = true
        m.updateSettings { $0.newAppsLetThrough = true; $0.hasCompletedOnboarding = true }
        m.enqueueAlert(PendingAlert(app: Self.app, endpoint: Endpoint(host: "api.fresh.example", ip: "203.0.113.1", port: 443, transport: .tcp)))
        for _ in 0..<200 where !backend.steps.contains("watched") { try await Task.sleep(for: .milliseconds(10)) }
        let answer = try #require(backend.steps.firstIndex(of: "watched"))
        #expect(backend.steps[..<answer].contains("rule") && m.pendingAlerts.isEmpty)
    }

    @Test func lockedSettingsRefuseAskingAboutWhatIsBlocked() throws {
        let (m, report) = try ready()
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .any, server: .domain("fresh.example"), direction: .outgoing), groupID: try #require(m.defaultGroup).id))
        m.updateSettings { $0.settingsEditingProtected = true }
        m.lockSettings()
        #expect(!m.applyNewAppReport(report, answers: Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, .ask) }), rest: .block))
        #expect(!m.applyNewAppReport(report, answers: Dictionary(uniqueKeysWithValues: report.servers.map { ($0.id, .ask) }), rest: .ask))
        #expect(m.rules.count == 1)
    }

    @Test func clearingTheHistoryTakesTheReportsAndTheirRules() throws {
        let m = try model { $0.newAppsLetThrough = true }
        connect(m)
        m.clearHistory()
        #expect(m.newApps.watches.isEmpty && m.rules.isEmpty && m.newApps.historyBegan != nil)
        connect(m)
        #expect(m.newApps.watches.isEmpty, "everything looks new after clearing")
    }

    @Test func theSavedReportNamesSuggestions() throws {
        let (m, report) = try ready()
        let saved = m.exportNewAppReport(report)
        #expect(saved.entries.count == 2 && saved.markdown().contains("## Suggested") && saved.markdown().contains("Known tracker"))
        #expect(String(decoding: try saved.json(), as: UTF8.self).contains("suggestions"))
    }
}

private final class OrderBackend: FilterBackend, @unchecked Sendable {
    let id = "order"
    let statusStream = AsyncStream.makeStream(of: FilterStatus.self).stream
    let connectionEvents = AsyncStream.makeStream(of: ConnectionEvent.self).stream
    let trafficSamples = AsyncStream.makeStream(of: TrafficSampleEvent.self).stream
    let pendingAlerts = AsyncStream.makeStream(of: PendingAlert.self).stream
    private let lock = NSLock()
    private var noted: [String] = []
    var steps: [String] { lock.withLock { noted } }
    func start() async {}
    func stop() async {}
    func apply(configuration: FilterConfiguration) async {
        try? await Task.sleep(for: .milliseconds(100))
        if configuration.rules.contains(where: { $0.action == .allow }) { lock.withLock { noted.append("rule") } }
    }
    func setEnabled(_ enabled: Bool) async {}
    func resolve(alert: PendingAlert, decision: AlertDecision) async { lock.withLock { noted.append(decision.origin.rawValue) } }
}
