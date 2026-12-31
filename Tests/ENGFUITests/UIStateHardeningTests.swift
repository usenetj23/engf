import CoreGraphics
import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("UI state hardening") struct UIStateHardeningTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.watchesNetwork = false
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    private func flow(ip: String, host: String? = nil) -> Connection {
        Connection(app: T.slack, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp),
                   verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    @Test func theKeptRuleCountFollowsRulesAndGroups() throws {
        let m = try model()
        #expect(m.ruleCount(for: T.slack) == 0)

        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .app(T.slack.ref())), groupID: m.defaultGroup!.id))
        #expect(m.ruleCount(for: T.slack) == 1)

        var group = AppGroup(name: "Chat", members: [])
        m.put(appGroups: [group])
        m.addRule(Rule(action: .deny, condition: RuleCondition(app: .group(group.id)), groupID: m.defaultGroup!.id))
        #expect(m.ruleCount(for: T.slack) == 1)

        group.members = [T.slack.ref()]
        m.put(appGroups: [group])
        #expect(m.ruleCount(for: T.slack) == 2)
    }


    @Test func reverseDNSNameIsOnlyALabel() throws {
        let m = try model()
        m.setMode(.silentAllow)
        let ip = "198.51.100.7"
        let c = flow(ip: ip)
        m.connections = [c]
        m.resolvedHosts[ip] = "cdn.apple.com"
        let node = try #require(GraphData(ConnectionSums([c]), resolved: m.resolvedHosts).node(host: ip))
        #expect(node.id == ip)
        #expect(node.label == "cdn.apple.com")
        #expect(m.connectionForGraphHost(node.id)?.id == c.id)

        m.blockGraphHost(node.id, ips: node.ips)
        #expect(!m.rules.contains { $0.condition.server == .domain("apple.com") })
        let cidr = try #require(CIDR(ip))
        #expect(m.rules.contains { $0.action == .deny && $0.condition.server == .cidr(cidr) })
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: nil, ip: ip, port: 443))?.action == .deny)
    }

    @Test func namedNodeBlocksItsHostName() throws {
        let m = try model()
        let c = flow(ip: "203.0.113.4", host: "tracker.example.com")
        m.connections = [c]
        let node = try #require(GraphData(ConnectionSums([c])).node(host: "tracker.example.com"))
        #expect(node.id == "tracker.example.com" && node.label == "tracker.example.com")
        m.blockGraphHost(node.id, ips: node.ips)
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: "tracker.example.com", ip: "203.0.113.4", port: 443))?.action == .deny)
    }

    @Test func aLocalLookupDoesNotMakeAHostLocal() throws {
        let server = flow(ip: "203.0.113.9", host: "files.example.com")
        var lookup = flow(ip: "192.168.1.53", host: "files.example.com")
        lookup.id += " lookup"
        for flows in [[server, lookup], [lookup, server]] {
            #expect(try #require(GraphData(ConnectionSums(flows)).node(host: "files.example.com")).isLAN == false)
        }
        #expect(try #require(GraphData(ConnectionSums([lookup])).node(host: "files.example.com")).isLAN)
    }

    @Test func monitorSearchMatchesTheResolvedName() throws {
        let m = try model()
        let ip = "198.51.100.8"
        let c = flow(ip: ip)
        m.resolvedHosts[ip] = "edge-7.cdn.example.net"
        m.searchText = "edge-7.cdn"
        #expect(m.matchesSearch(c))
        m.searchText = "unrelated.example"
        #expect(!m.matchesSearch(c))
    }


    @Test func lockdownCountsAsEnforcedOnlyWhileTheFilterRuns() throws {
        let m = try model()
        m.status = .active
        m.setLockdown(true)
        #expect(m.isLockdownEnforced)
        m.setFilterEnabled(false)
        #expect(!m.isLockdownEnforced)
        #expect(m.evaluate(ConnectionRequest(app: T.slack, host: "a.example", ip: "203.0.113.50", port: 443))?.action == .allow)
        m.setFilterEnabled(true)
        m.status = .monitoringOnly
        #expect(!m.isLockdownEnforced)
    }


    private func lockedModel() throws -> AppModel {
        let m = try model()
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        #expect(!m.isSettingsLocked, "turning the lock on does not lock out the user who did it")
        m.lockSettings()
        #expect(m.isSettingsLocked)
        m.lastError = nil
        return m
    }

    @Test func lockedSettingsRefuseUserChanges() throws {
        let m = try lockedModel()
        m.updateSettings(by: .user) { $0.showAlerts = false }
        #expect(m.settings.showAlerts)
        #expect(m.lastError != nil)
        let mode = m.mode
        m.setMode(mode == .silentDeny ? .silentAllow : .silentDeny, by: .user)
        #expect(m.mode == mode)
        m.setFilterEnabled(false, by: .user)
        #expect(m.filterEnabled)
        m.pauseProtection(for: 600, by: .user)
        #expect(m.pause == nil)
        m.updateSettings(by: .user) { $0.settingsEditingProtected = false }
        #expect(m.settings.settingsEditingProtected)
    }

    @Test func lockedSettingsStillAllowRaisingProtection() throws {
        let m = try lockedModel()
        m.setLockdown(true, by: .user)
        #expect(m.lockdown)
        m.setLockdown(false, by: .user)
        #expect(m.lockdown, "lifting lockdown needs an unlock")
        m.setFilterEnabled(false)
        m.setFilterEnabled(true, by: .user)
        #expect(m.filterEnabled)
    }

    @Test func lockedSettingsLetTheAppItselfChangeState() throws {
        let m = try lockedModel()
        m.updateSettings { $0.alertsIgnoredHosts = ["noise.example"] }
        #expect(m.settings.alertsIgnoredHosts == ["noise.example"])
        m.setLockdown(true)
        m.setLockdown(false)
        #expect(!m.lockdown)
        m.setMode(.silentDeny)
        #expect(m.mode == .silentDeny)
        #expect(m.lastError == nil)
    }

    @Test func unlockingAllowsUserChangesUntilLockedAgain() throws {
        let m = try lockedModel()
        m.unlockSettings()
        m.updateSettings(by: .user) { $0.showAlerts = false }
        #expect(!m.settings.showAlerts)
        m.lockSettings()
        m.updateSettings(by: .user) { $0.showAlerts = true }
        #expect(!m.settings.showAlerts)
    }
}

@MainActor
@Suite("Why eNGF is not filtering") struct FilterStatusDetailTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator())
        m.watchesNetwork = false
        m.bootstrapDefaults()
        m.isLoaded = true
        return m
    }

    @Test func whileOnlyMonitoringTheSubtitleGivesTheReasonInsteadOfTheMode() throws {
        let m = try model()
        m.status = .active
        #expect(m.statusSubtitle.contains(m.mode.longTitle))
        #expect(m.filterStatusDetail == nil && !m.isFilterStalled)

        m.status = .monitoringOnly
        m.filterProblem = "Lost contact with the filter extension; reconnecting"
        #expect(m.filterStatusDetail == "Lost contact with the filter extension; reconnecting")
        #expect(m.statusSubtitle.hasPrefix("Lost contact"))
        #expect(!m.statusSubtitle.contains(m.mode.longTitle))
        #expect(m.isFilterStalled)
    }

    @Test func withMonitoringOnlyTheSubtitleSaysMonitoringInsteadOfTheMode() throws {
        let m = try model()
        m.status = .active
        m.setMonitorOnly(true, by: .user)
        #expect(m.statusText == FilterStatus.active.text)
        #expect(m.statusSubtitle.hasPrefix("Monitoring Mode") && !m.statusSubtitle.contains(m.mode.longTitle))
        m.setMonitorOnly(false, by: .user)
        #expect(m.statusSubtitle.hasPrefix(m.mode.longTitle))
    }

    @Test func aFilterExtensionOfAnotherVersionIsNamedAndCanBeReinstalled() throws {
        let m = try model()
        var reinstalls = 0
        m.reinstallFilter = { reinstalls += 1 }
        m.selfCheckOutcome = .failed([.versionMismatch(running: "0.2.1 (200)", expected: "0.3.0 (205)")])
        m.status = .monitoringOnly
        m.filterProblem = "Lost contact with the filter extension; reconnecting"
        #expect(m.filterStatusDetail == "Filter extension 0.2.1 (200) is still running, eNGF is 0.3.0 (205)")
        #expect(m.offersFilterReinstall)
        #expect(m.menuBarStatusText == "Monitoring only: not filtering, filter extension 0.2.1 (200) runs")
        m.reinstallFilter?()
        #expect(reinstalls == 1)

        m.status = .active
        #expect(m.filterVersionDifference == nil && m.filterStatusDetail == nil && !m.offersFilterReinstall)
    }

    @Test func whileAnotherUsersEngfHoldsTheFilterTheReasonIsShownAndNoReinstallOffered() throws {
        let m = try model()
        m.reinstallFilter = {}
        m.status = .monitoringOnly
        m.filterProblem = CaptureAccessState.connectedElsewhere.text
        #expect(m.statusText != FilterStatus.active.text && m.isFilterStalled)
        #expect(m.filterStatusDetail == "Another user's eNGF is connected to the extension")
        #expect(!m.offersFilterReinstall)
    }

    @Test func aFilterTurnedOffByTheUserIsNotStalled() throws {
        let m = try model()
        m.reinstallFilter = {}
        m.status = .off
        #expect(!m.isFilterStalled && !m.offersFilterReinstall && m.filterStatusDetail == nil)
        m.setFilterEnabled(false)
        m.status = .monitoringOnly
        #expect(!m.isFilterStalled)
    }

    @Test func theProblemReportSaysWhyTheFilterIsNotInUse() throws {
        let m = try model()
        m.status = .monitoringOnly
        m.filterProblem = "Restart your Mac to finish installing the filter extension"
        #expect(m.permissionStates(notifications: .allowed).contains { $0.name == "Why not filtering" && $0.state.hasPrefix("Restart your Mac") })
    }
}
