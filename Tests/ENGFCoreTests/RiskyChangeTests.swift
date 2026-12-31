import Foundation
import Testing
@testable import ENGFCore

@Suite("Risky changes and the revert window")
struct RiskyChangeTests {
    private let group = RuleGroup(name: "Default")
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func config(_ rules: [Rule] = [], change: (inout FilterConfiguration) -> Void = { _ in }) -> FilterConfiguration {
        var c = FilterConfiguration(rules: rules, groups: [group])
        change(&c)
        return c
    }

    private func denyAll(enabled: Bool = true) -> Rule {
        Rule(action: .deny, condition: RuleCondition(direction: .both), isEnabled: enabled, groupID: group.id)
    }

    private func window(_ seconds: TimeInterval = 60, id: UUID = UUID(), kinds: Set<RiskyChange> = Set(RiskyChange.allCases)) -> RevertWindow {
        RevertWindow(id: id, deadline: now.addingTimeInterval(seconds), kinds: kinds)
    }


    @Test("Turning on Lockdown, Silent Deny or the VPN kill switch is risky; turning them off is not")
    func switches() {
        let plain = config()
        let risky = config { $0.lockdown = true; $0.mode = .silentDeny; $0.vpnKillSwitch = true }
        let plan = RevertPlan(from: plain, to: risky)
        #expect(plan.kinds == [.lockdown, .silentDeny, .vpnKillSwitch])
        #expect(plan.lockdown == false && plan.mode == .alert && plan.vpnKillSwitch == false)
        #expect(RevertPlan(from: risky, to: plain).isEmpty)
        let back = plan.applied(to: risky)
        #expect(!back.lockdown && back.mode == .alert && !back.vpnKillSwitch)
    }

    @Test("Silent Deny that comes with another profile is the profile's choice, not a risky change")
    func modeWithProfile() {
        let home = Profile(name: "Home", mode: .alert)
        let hotel = Profile(name: "Hotel", mode: .silentDeny)
        let before = config { $0.profile = home }
        let after = config { $0.profile = hotel; $0.mode = .silentDeny }
        #expect(RevertPlan(from: before, to: after).isEmpty)
        let sameProfile = config { $0.profile = home; $0.mode = .silentDeny }
        #expect(RevertPlan(from: before, to: sameProfile).kinds == [.silentDeny])
    }

    @Test("A new Deny rule for every connection is switched off; an existing one that became risky gets its earlier version back")
    func denyAllRules() {
        let fresh = denyAll()
        var plan = RevertPlan(from: config(), to: config([fresh]))
        #expect(plan.kinds == [.denyAll] && plan.disabledRules == [fresh.id] && plan.rules.isEmpty)
        #expect(plan.applied(to: config([fresh])).rules.first?.isEnabled == false)

        let off = denyAll(enabled: false)
        var on = off
        on.isEnabled = true
        plan = RevertPlan(from: config([off]), to: config([on]))
        #expect(plan.kinds == [.denyAll] && plan.rules == [off] && plan.disabledRules.isEmpty)
        #expect(plan.applied(to: config([on])).rules == [off])
        #expect(RevertPlan(from: config([on]), to: config([on])).isEmpty)
    }

    @Test("A Deny of one port for every app to any server is broad; one for an app, a server or incoming only is not")
    func broadness() {
        var dns = denyAll()
        dns.condition.port = .single(53)
        #expect(dns.riskyKind == .denyAll)
        var oneApp = denyAll()
        oneApp.condition.app = .app(AppRef(name: "App", bundleID: "com.example.app"))
        #expect(oneApp.riskyKind == nil)
        var oneServer = denyAll()
        oneServer.condition.server = .domain("example.com")
        #expect(oneServer.riskyKind == nil)
        var incoming = denyAll()
        incoming.condition.direction = .incoming
        #expect(incoming.riskyKind == nil)
        var allow = denyAll()
        allow.action = .allow
        #expect(allow.riskyKind == nil)
    }

    @Test("Blocking named countries is not risky; every country except some, one interface or all verified programs is")
    func countries() {
        func deny(_ change: (inout RuleCondition) -> Void) -> Rule { var r = denyAll(); change(&r.condition); return r }
        for direction in [DirectionMatcher.outgoing, .both] {
            let rule = deny { $0.direction = direction; $0.geo = .countries(["CN", "RU"]) }
            #expect(rule.riskyKind == nil && RevertPlan(from: config(), to: config([rule])).isEmpty)
            #expect(deny { $0.direction = direction; $0.geo = .except(["PL"]) }.riskyKind == .denyAll)
        }
        #expect(deny { $0.interface = .named("en0") }.riskyKind == .denyAll)
        #expect(deny { $0.verifiedOnly = true }.riskyKind == .denyAll)
        #expect(deny { $0.verifiedOnly = true; $0.geo = .countries(["CN"]) }.riskyKind == nil)
        let narrow = deny { $0.geo = .countries(["CN"]) }
        var wide = narrow
        wide.condition.geo = .any
        #expect(RevertPlan(from: config([narrow]), to: config([wide])).rules == [narrow])
        var scheduled = deny { $0.geo = .countries(["CN"]) }
        (scheduled.action, scheduled.scheduledAction) = (.allow, .deny)
        #expect(scheduled.riskyKind == nil)
    }

    @Test("An Allow rule that routes and blocks when its interface is gone is risky; one that goes direct is not")
    func routeKillSwitch() {
        var rule = Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: "App", bundleID: "com.example.app"))), groupID: group.id)
        rule.routeVia = .interface(name: "utun4")
        rule.routeIfUnavailable = .block
        #expect(rule.riskyKind == .routeKillSwitch)
        #expect(RevertPlan(from: config(), to: config([rule])).kinds == [.routeKillSwitch])
        rule.routeIfUnavailable = .direct
        #expect(rule.riskyKind == nil)
    }

    @Test("Only the guarded kinds are put back")
    func guarding() {
        let risky = config([denyAll()]) { $0.lockdown = true }
        let plan = RevertPlan(from: config(), to: risky, guarding: [.denyAll])
        #expect(plan.kinds == [.denyAll] && plan.lockdown == nil)
        #expect(plan.applied(to: risky).lockdown)
    }

    @Test("The time offered is bounded to the choices")
    func bounded() {
        #expect(RevertWindow.bounded(seconds: 0) == 30)
        #expect(RevertWindow.bounded(seconds: 60) == 60)
        #expect(RevertWindow.bounded(seconds: 200) == 120)
        #expect(RevertWindow.bounded(seconds: 100_000) == 300)
        #expect(RiskyChange.titles([.vpnKillSwitch, .lockdown]) == "Lockdown, blocking outside a VPN")
    }


    @Test("A risky update opens a window with the filter's own plan; the deadline is bounded")
    func receiveOpens() throws {
        var incoming = config { $0.lockdown = true }
        incoming.revertWindow = window(100_000)
        let step = RevertGuard.receive(incoming, inForce: config(), now: now)
        let open = try #require(step.configuration.revertWindow)
        #expect(step.reverted == nil && step.configuration.lockdown)
        #expect(open.plan?.kinds == [.lockdown])
        #expect(open.deadline == now.addingTimeInterval(RevertWindow.maximumSeconds))
    }

    @Test("Nothing risky against what is enforced closes the window; an update without one is taken as kept")
    func receiveCloses() {
        var harmless = config()
        harmless.revertWindow = window()
        #expect(RevertGuard.receive(harmless, inForce: config(), now: now).configuration.revertWindow == nil)

        var risky = config { $0.lockdown = true }
        risky.revertWindow = window()
        let opened = RevertGuard.receive(risky, inForce: config(), now: now).configuration
        let kept = RevertGuard.receive(config { $0.lockdown = true }, inForce: opened, now: now.addingTimeInterval(10))
        #expect(kept.configuration.revertWindow == nil && kept.configuration.lockdown && kept.reverted == nil)
        #expect(RevertGuard.expire(kept.configuration, now: now.addingTimeInterval(3600)) == nil)
    }

    @Test("At the deadline the change is put back and the app is told; not before")
    func expires() throws {
        let id = UUID()
        var risky = config([denyAll()]) { $0.mode = .silentDeny }
        risky.revertWindow = window(60, id: id)
        let opened = RevertGuard.receive(risky, inForce: config(), now: now).configuration
        #expect(RevertGuard.expire(opened, now: now.addingTimeInterval(59)) == nil)
        let step = try #require(RevertGuard.expire(opened, now: now.addingTimeInterval(60)))
        #expect(step.configuration.revertWindow == nil && step.configuration.mode == .alert)
        #expect(step.configuration.rules.first?.isEnabled == false)
        #expect(step.reverted == RevertNotice(id: id, kinds: [.silentDeny, .denyAll], at: now.addingTimeInterval(60)))
    }

    @Test("A later update in the same window is measured from the state before the window opened")
    func laterUpdate() throws {
        let id = UUID()
        var first = config { $0.lockdown = true }
        first.revertWindow = window(60, id: id)
        let opened = RevertGuard.receive(first, inForce: config(), now: now).configuration
        var second = config { $0.lockdown = true; $0.vpnKillSwitch = true; $0.alertTimeout = 30 }
        second.revertWindow = window(60, id: id)
        let grown = RevertGuard.receive(second, inForce: opened, now: now.addingTimeInterval(5)).configuration
        #expect(grown.revertWindow?.plan?.kinds == [.lockdown, .vpnKillSwitch])
        let back = try #require(RevertGuard.expire(grown, now: now.addingTimeInterval(120))).configuration
        #expect(!back.lockdown && !back.vpnKillSwitch && back.alertTimeout == 30)
    }

    @Test("An app that resends after the deadline gets the change put back at once, and told again")
    func resendAfterRevert() throws {
        let id = UUID()
        var risky = config { $0.lockdown = true }
        risky.revertWindow = window(60, id: id)
        let opened = RevertGuard.receive(risky, inForce: config(), now: now).configuration
        let reverted = try #require(RevertGuard.expire(opened, now: now.addingTimeInterval(61))).configuration
        let again = RevertGuard.receive(risky, inForce: reverted, now: now.addingTimeInterval(90))
        #expect(!again.configuration.lockdown && again.configuration.revertWindow == nil)
        #expect(again.reverted?.id == id)
    }

    @Test("The window survives a restart: it is saved with the configuration and expires after it is read back")
    func restart() throws {
        var risky = config { $0.vpnKillSwitch = true }
        risky.revertWindow = window(60)
        let opened = RevertGuard.receive(risky, inForce: config(), now: now).configuration
        let data = try #require(FilterIPC.encode(opened))
        guard case .ready(let saved) = SavedConfiguration.read(data) else { Issue.record("not read back"); return }
        #expect(saved.revertWindow == opened.revertWindow)
        let step = try #require(RevertGuard.expire(saved, now: now.addingTimeInterval(600)))
        #expect(!step.configuration.vpnKillSwitch)
    }


    @Test("An update that carries a plan of its own is refused; a malformed window does not decode")
    func boundary() throws {
        var update = ConfigurationUpdate(configuration: config { $0.lockdown = true }, contents: [])
        update.configuration.revertWindow = window()
        let accepted = try #require(FilterIPC.encode(update))
        if case .failure = ConfigurationGate.decode(accepted) { Issue.record("a window without a plan is refused") }
        update.configuration.revertWindow?.plan = RevertPlan(from: config(), to: config { $0.lockdown = true })
        let carrying = try #require(FilterIPC.encode(update))
        guard case .failure(let fault) = ConfigurationGate.decode(carrying) else { Issue.record("a plan from the app is taken"); return }
        #expect(fault.reason.contains("revert plan"))

        let json = try #require(String(data: accepted, encoding: .utf8))
        let broken = Data(json.replacingOccurrences(of: "\"kinds\":[", with: "\"kinds\":[\"everything\",").utf8)
        guard case .failure = ConfigurationGate.decode(broken) else { Issue.record("an unknown kind is taken"); return }
    }

    @Test("The setting is on by default for one minute, stays with this Mac and reads back bounded")
    func setting() throws {
        let defaults = AppSettings()
        #expect(defaults.revertRiskyChanges && defaults.revertSeconds == 60)
        var local = AppSettings()
        local.revertRiskyChanges = false
        local.revertSeconds = 300
        let kept = AppSettings().keepingLocal(from: local)
        #expect(!kept.revertRiskyChanges && kept.revertSeconds == 300)
        var odd = AppSettings()
        odd.revertSeconds = 7
        let read = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(odd))
        #expect(read.revertSeconds == 30)
    }
}
