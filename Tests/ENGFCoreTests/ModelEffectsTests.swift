import Foundation
import Testing
@testable import ENGFCore

@Suite("Settings effects, launch ends and restated verdicts") struct ModelEffectsTests {
    private let now = Date(timeIntervalSince1970: 1_000_000)

    private func effects(_ change: (inout AppSettings) -> Void) -> SettingsEffects {
        var new = AppSettings()
        change(&new)
        return SettingsEffects(from: AppSettings(), to: new)
    }

    @Test func noChangeCallsForNothing() {
        #expect(effects { _ in } == SettingsEffects(from: AppSettings(), to: AppSettings()))
        let none = effects { _ in }
        #expect(!none.reconfiguresFilter && !none.restartsResolver && !none.changesTripwires && !none.changesHomeSource)
        #expect(!none.endsAlerts && !none.togglesLocations && !none.reconnectsSyslog && !none.changesForwarding)
    }

    @Test func eachSettingReachesOnlyWhatReadsIt() {
        let timeout = effects { $0.alertTimeout = 30 }
        #expect(timeout.reconfiguresFilter && !timeout.restartsResolver)
        let upstream = effects { $0.dnsUpstreamURL = "https://dns.example/dns-query" }
        #expect(upstream.restartsResolver && !upstream.reconfiguresFilter)
        #expect(effects { $0.honeyPortEnabled = true }.changesTripwires)
        #expect(effects { $0.showLocations.toggle() }.togglesLocations)
        let icon = effects { $0.showMenuBarIcon = false }
        #expect(!icon.reconfiguresFilter && !icon.restartsResolver && !icon.changesTripwires)
    }

    @Test func onlyTurningAlertsOffEndsThem() {
        #expect(effects { $0.showAlerts = false }.endsAlerts)
        var off = AppSettings()
        off.showAlerts = false
        #expect(!SettingsEffects(from: off, to: AppSettings()).endsAlerts)
    }

    @Test func aNewSyslogTargetReconnectsInsteadOfOnlyForwarding() {
        let format: SyslogFormat = AppSettings().syslogFormat == .rfc3164 ? .cef : .rfc3164
        let formatOnly = effects { $0.syslogFormat = format }
        #expect(formatOnly.changesForwarding && !formatOnly.reconnectsSyslog)
        let both = effects { $0.syslogFormat = format; $0.syslogTarget = "logs.example:514" }
        #expect(both.reconnectsSyslog && !both.changesForwarding)
    }

    @Test func keptRulesEndAtLaunchByTheirLifetime() {
        #expect(RuleLifetime.untilQuit.isOver(atLaunch: now, afterRestart: false, afterLogout: false))
        #expect(RuleLifetime.untilRestart.isOver(atLaunch: now, afterRestart: true, afterLogout: false))
        #expect(!RuleLifetime.untilRestart.isOver(atLaunch: now, afterRestart: false, afterLogout: true))
        #expect(RuleLifetime.untilLogout.isOver(atLaunch: now, afterRestart: false, afterLogout: true))
        #expect(!RuleLifetime.untilLogout.isOver(atLaunch: now, afterRestart: true, afterLogout: false))
        #expect(!RuleLifetime.forever.isOver(atLaunch: now, afterRestart: true, afterLogout: true))
        #expect(RuleLifetime.until(now).isOver(atLaunch: now, afterRestart: false, afterLogout: false))
        #expect(!RuleLifetime.until(now.addingTimeInterval(1)).isOver(atLaunch: now, afterRestart: false, afterLogout: false))
    }

    @Test func observedAndOneTimeVerdictsAreHistory() {
        #expect(!Verdict(action: .allow, source: .oneTimeDecision, reason: "").isReevaluable)
        #expect(!Verdict(action: .allow, source: .filterDisabled, reason: "").isReevaluable)
        #expect(!Verdict(action: .allow, source: .paused, reason: "").isReevaluable)
        #expect(Verdict(action: .deny, source: .rule(UUID()), reason: "").isReevaluable)
        #expect(Verdict(action: .allow, source: .modeDefault(.alert), reason: "").isReevaluable)
    }

    @Test func aVerdictIsRestatedOnlyWhenRulesDecideDifferently() {
        let rule = UUID()
        let byRule = Verdict(action: .deny, source: .rule(rule), reason: "Denied by a rule")
        #expect(byRule.restated(by: byRule, mode: .alert) == nil)
        #expect(byRule.restated(by: Verdict(action: .allow, source: .paused, reason: ""), mode: .alert) == nil)
        #expect(byRule.restated(by: Verdict(action: .allow, source: .filterDisabled, reason: ""), mode: .alert) == nil)
        let allowed = Verdict(action: .allow, source: .rule(UUID()), reason: "Allowed by another rule")
        #expect(byRule.restated(by: allowed, mode: .alert) == allowed)
    }

    @Test func whereNoRuleDecidesAnyMoreTheActionStands() {
        let ask = Verdict(action: .ask, source: .modeDefault(.alert), reason: "Ask")
        let byRule = Verdict(action: .deny, source: .rule(UUID()), reason: "Denied by a rule")
        let restated = byRule.restated(by: ask, mode: .silentDeny)
        #expect(restated?.action == .deny)
        #expect(restated?.source == .modeDefault(.silentDeny))
        let byDefault = Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Default")
        #expect(byDefault.restated(by: ask, mode: .alert) == nil)
    }
}
