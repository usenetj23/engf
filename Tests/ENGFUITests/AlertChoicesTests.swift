import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Alert card choices") struct AlertChoicesTests {
    private func alert(host: String?, ip: String, port: UInt16 = 443, app: AppIdentity = T.browser) -> PendingAlert {
        PendingAlert(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp))
    }

    @Test func namedHostOffersHostDomainAndAny() {
        let options = AlertChoices.serverOptions(for: alert(host: "cdn.example.com", ip: "203.0.113.5"), hostGroups: [])
        #expect(options.map(\.value) == [.host, .domain, .any])
        #expect(options.map(\.label) == ["cdn.example.com", "example.com", "Any server"])
    }

    @Test func aCloudHostOffersEveryDomainItLiesIn() throws {
        let cloud = alert(host: "node65.centralus.cloudapp.azure.com", ip: "203.0.113.5")
        let options = AlertChoices.serverOptions(for: cloud, hostGroups: [])
        #expect(options.map(\.value) == [.host, .domain, .within("centralus.cloudapp.azure.com"), .within("cloudapp.azure.com"), .within("azure.com"), .any])
        #expect(options[2].label == "Shared: centralus.cloudapp.azure.com")
        let own = AlertChoices.serverOptions(for: alert(host: "a.b.example.com", ip: "203.0.113.5"), hostGroups: [])
        #expect(own.map(\.label) == ["a.b.example.com", "b.example.com", "example.com", "Any server"])
        let decision = AlertDecision(action: .allow, serverScope: .within("cloudapp.azure.com"))
        let rule = try #require(decision.makeRule(for: cloud, groupID: UUID()))
        #expect(rule.condition.server == .domain("cloudapp.azure.com"))
        #expect(decision.summary(for: cloud).contains("any server in cloudapp.azure.com"))
        let other = alert(host: "cdn.example.com", ip: "203.0.113.6")
        #expect(decision.makeRule(for: other, groupID: UUID())?.condition.server == .host("cdn.example.com"))
        #expect(!decision.summary(for: other).contains("azure"))
        #expect(AppModel.similarDomain(for: cloud, scope: decision.serverScope) == "cloudapp.azure.com")
        #expect(AppModel.similarDomain(for: cloud, scope: .host) == "node65.centralus.cloudapp.azure.com")
        #expect(AppModel.similarDomain(for: alert(host: "a.b.example.com", ip: "203.0.113.5"), scope: .within("b.example.com")) == "example.com")
    }

    @Test func aDomainScopeIsReadBackOnlyWhenItIsOne() {
        let scope = AlertDecision.ServerScope.within("azure.com")
        #expect(AlertDecision.ServerScope(rawValue: scope.rawValue) == scope)
        for text in ["within:", "within:com", "within:a b.com", "within:*"] { #expect(AlertDecision.ServerScope(rawValue: text) == nil, "\(text)") }
    }

    @Test func baseDomainSaysHowFarEachEntryReaches() {
        let options = AlertChoices.serverOptions(for: alert(host: "example.com", ip: "203.0.113.5"), hostGroups: [])
        #expect(options.map(\.label) == ["Only example.com", "example.com and subdomains", "Any server"])
    }

    @Test func privateAddressOffersSubnetGroupsAndLocalNetwork() throws {
        let group = HostGroup(name: "Printers", entries: ["192.168.1.0/24"])
        let lan = alert(host: nil, ip: "192.168.1.20")
        let options = AlertChoices.serverOptions(for: lan, hostGroups: [group])
        #expect(options.map(\.value) == [.host, .subnet, .group(group.id), .localNetwork, .any])
        let subnet = try #require(lan.endpoint.subnet)
        #expect(options.map(\.label) == ["192.168.1.20", subnet.description, "Printers", "Local network", "Any server"])
    }

    @Test func publicAddressOffersOnlyItselfAndAny() {
        #expect(AlertChoices.serverScopes(for: alert(host: nil, ip: "203.0.113.5")) == [.host, .any])
        #expect(AlertChoices.serverScopes(for: alert(host: "203.0.113.5", ip: "203.0.113.5")) == [.host, .any])
    }

    @Test func unknownAddressWithAnIPHostOffersHostAndAny() {
        #expect(AlertChoices.serverScopes(for: alert(host: "10.0.0.1", ip: "::")) == [.host, .any])
    }

    @Test func preferredScopeIsUsedOnlyWhenOffered() {
        #expect(AlertChoices.initialServerScope(among: [.host, .domain, .any], preferred: .domain) == .domain)
        #expect(AlertChoices.initialServerScope(among: [.host, .any], preferred: .domain) == .host)
        #expect(AlertChoices.initialServerScope(among: [], preferred: .domain) == .any)
    }

    @Test func portIsNamedByNumberOrByProtocol() {
        #expect(AlertChoices.portOptions(for: alert(host: "a.example.com", ip: "203.0.113.5")).map(\.label) == ["443", "Any"])
        let portless = AlertChoices.portOptions(for: alert(host: "a.example.com", ip: "203.0.113.5", port: 0))
        #expect(portless.map(\.label) == [TransportProtocol.tcp.title, "Any"])
    }

    @Test func suggestionCannotBeAnsweredOnce() {
        #expect(AlertChoices.rememberOptions(isSuggestion: false).first?.value == .once)
        #expect(!AlertChoices.rememberOptions(isSuggestion: true).map(\.value).contains(.once))
        #expect(AlertChoices.rememberOptions(isSuggestion: true).count == AlertDecision.Remember.allCases.count - 1)
    }

    @Test func neighbourStopsAtEitherEnd() {
        let values = [1, 2, 3]
        #expect(AlertChoices.neighbour(of: 2, in: values, offset: 1) == 3)
        #expect(AlertChoices.neighbour(of: 3, in: values, offset: 1) == 3)
        #expect(AlertChoices.neighbour(of: 1, in: values, offset: -1) == 1)
        #expect(AlertChoices.neighbour(of: 9, in: values, offset: 1) == 1)
        #expect(AlertChoices.neighbour(of: 9, in: [Int](), offset: 1) == 9)
    }

    @Test func summaryNamesTwoApplicationsAndCountsTheRest() {
        let other = AppIdentity(name: "Mail", bundleID: "com.example.mail", path: "/Applications/Mail.app/Contents/MacOS/Mail", signing: .apple)
        let third = AppIdentity(name: "Notes", bundleID: "com.example.notes", path: "/Applications/Notes.app/Contents/MacOS/Notes", signing: .apple)
        let fourth = AppIdentity(name: "Music", bundleID: "com.example.music", path: "/Applications/Music.app/Contents/MacOS/Music", signing: .apple)
        let ip = "203.0.113.5"
        #expect(AlertChoices.applicationsSummary(of: [alert(host: nil, ip: ip), alert(host: nil, ip: ip)]) == "Browser")
        #expect(AlertChoices.applicationsSummary(of: [alert(host: nil, ip: ip), alert(host: nil, ip: ip, app: other)]) == "Browser, Mail")
        let four = [T.browser, other, T.browser, third, fourth].map { alert(host: nil, ip: ip, app: $0) }
        #expect(AlertChoices.applicationsSummary(of: four) == "Browser, Mail and 2 more")
    }

    @Test func waitingTimeShowsFromFiveSeconds() {
        #expect(AlertChoices.waitingLabel(seconds: 4) == nil)
        #expect(AlertChoices.waitingLabel(seconds: 5) == "5 sec ago")
        #expect(AlertChoices.waitingLabel(seconds: 59) == "59 sec ago")
        #expect(AlertChoices.waitingLabel(seconds: 125) == "2 min ago")
    }

    @Test func responsibleApplicationIsNamedFirst() {
        let helper = AppIdentity(name: "git-remote-http", path: "/usr/libexec/git-core/git-remote-http", signing: .apple)
        let terminal = AppIdentity(name: "iTerm", bundleID: "com.example.iterm", path: "/Applications/iTerm.app/Contents/MacOS/iTerm", signing: .apple)
        let pending = alert(host: "github.com", ip: "203.0.113.5", app: helper)
        #expect(AlertChoices.applicationTitle(of: pending, responsible: nil) == "git-remote-http")
        #expect(AlertChoices.applicationTitle(of: pending, responsible: terminal) == "iTerm via \(helper.helperName ?? helper.name)")
    }


    private var draft: AlertAnswerDraft {
        var draft = AlertAnswerDraft(serverScope: .domain, remember: .hour)
        draft.portScope = .any
        draft.notes = "work"
        draft.limitToStarter = true
        draft.limitToProfile = true
        return draft
    }

    @Test func ownAnswerCarriesNoteStarterAndProfile() {
        let starter = AppIdentity(name: "iTerm", bundleID: "com.example.iterm", path: "/Applications/iTerm.app/Contents/MacOS/iTerm", signing: .apple)
        let decision = draft.decision(.deny, for: alert(host: "a.example.com", ip: "203.0.113.5"), starter: starter)
        #expect(decision.action == .deny)
        #expect(decision.serverScope == .domain && decision.portScope == .any && decision.remember == .hour)
        #expect(decision.notes == "work")
        #expect(decision.starter == starter.ref())
        #expect(decision.onlyThisProfile == true)
        #expect(decision.origin == .user)
    }

    @Test func emptyNoteAndSwitchedOffLimitsAreLeftOut() {
        let plain = AlertAnswerDraft(serverScope: .host, remember: .forever)
        let decision = plain.decision(.allow, for: alert(host: "a.example.com", ip: "203.0.113.5"), starter: T.browser)
        #expect(decision.notes == nil)
        #expect(decision.starter == nil)
        #expect(decision.onlyThisProfile == nil)
        #expect(decision.script == nil)
    }

    @Test func answerForAnotherAlertDropsNoteAndStarter() {
        let decision = draft.decision(.allow, forOther: alert(host: "b.example.com", ip: "203.0.113.6"))
        #expect(decision.notes == nil && decision.starter == nil)
        #expect(decision.serverScope == .domain && decision.remember == .hour && decision.onlyThisProfile == true)
    }

    @Test func answerForAllDropsNoteStarterAndScript() {
        let decision = draft.decisionForAll(.deny)
        #expect(decision.action == .deny)
        #expect(decision.notes == nil && decision.starter == nil && decision.script == nil)
        #expect(decision.onlyThisProfile == true)
    }

    @Test func freshDraftLimitsToTheScript() {
        #expect(AlertAnswerDraft(serverScope: .host, remember: .forever).limitToScript)
        #expect(AlertAnswerDraft(serverScope: .host, remember: .forever).portScope == .one)
    }


    @Test func cancellingQuitReturnsToAnOpenAllConfirmation() {
        var footer = AlertFooterState()
        #expect(footer.mode(pid: 42) == .answer)
        footer.confirmingAll = .allow
        #expect(footer.mode(pid: 42) == .confirmAll(.allow))
        footer.confirmingQuit = true
        #expect(footer.mode(pid: 42) == .confirmQuit(force: true, pid: 42))
        footer.confirmingQuit = nil
        #expect(footer.mode(pid: 42) == .confirmAll(.allow))
        footer.confirmingAll = nil
        #expect(footer.mode(pid: 42) == .answer)
    }

    @Test func quitIsNotAskedWithoutAProcess() {
        let footer = AlertFooterState(confirmingAll: .deny, confirmingQuit: false)
        #expect(footer.mode(pid: nil) == .confirmAll(.deny))
        #expect(AlertFooterState(confirmingQuit: false).mode(pid: nil) == .answer)
    }

    @Test func denyAndQuitIsConfirmedOnlyForAProcess() {
        var footer = AlertFooterState(confirmingAll: .allow)
        footer.confirmingDenyAndQuit = true
        #expect(footer.mode(pid: 42) == .confirmDenyAndQuit)
        #expect(footer.mode(pid: nil) == .confirmAll(.allow))
        footer.confirmingQuit = false
        #expect(footer.mode(pid: 42) == .confirmQuit(force: false, pid: 42))
    }
}
