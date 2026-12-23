import Foundation
import ENGFCore

extension AppModel {
    func overviewAreas(now: Date = Date()) -> [OverviewArea] {
        let s = settings
        let usage = ConfigurationUsage.gather(settings: s, rules: rules, profiles: profiles, schedules: schedules,
                                              blocklists: blocklists, appGroups: appGroups, now: now)
        func onOff(_ on: Bool) -> String { on ? "On" : "Off" }
        var filterState: String {
            guard filterEnabled else { return "Off" }
            if let rule = rule(id: denyAllRuleID) { return "On, Alert, but “\(ruleTitle(rule))” denies everything first: nothing is asked" }
            return "On, when no rule matches: \(mode.title)"
        }
        func ruleUse(_ rule: Rule, _ detail: String) -> OverviewRow.Use {
            OverviewRow.Use(id: "rule-\(rule.id)", title: rule.displayName(appGroups: appGroups), detail: detail) { [self] in showInRules(rule.id) }
        }
        func referenceUse(_ ref: Reference) -> OverviewRow.Use {
            switch ref.holder {
            case .rule(let id):
                return OverviewRow.Use(id: ref.id, title: ref.holderName, detail: "Rule, \(ref.detail)") { [self] in showInRules(id) }
            case .profile(let id):
                return OverviewRow.Use(id: ref.id, title: ref.holderName, detail: "Profile, \(ref.detail)") { [self] in selectedProfileID = id; navigate(to: .profiles) }
            case .appGroup:
                return OverviewRow.Use(id: ref.id, title: ref.holderName, detail: "Application group, \(ref.detail)") { [self] in navigate(to: .applications, search: ref.holderName) }
            case .blocklist:
                return OverviewRow.Use(id: ref.id, title: ref.holderName, detail: ref.detail) { [self] in navigate(to: .blocklists) }
            case .setting:
                return OverviewRow.Use(id: ref.id, title: ref.holderName, detail: "Setting, \(ref.detail)") { [self] in openSettings(tab: .protection) }
            }
        }
        let protection = OverviewDestination.settings(.protection)

        let filtering = OverviewArea(title: "Filtering", rows: [
            OverviewRow(id: "filter", title: "Filter connections",
                        state: filterState,
                        isOn: filterEnabled, short: "Whether eNGF decides connections, and what happens when no rule matches.",
                        more: "With the filter on, every new connection is checked against your rules. The mode decides what happens when no rule matches: ask you, allow silently or deny silently. Rules always apply first.",
                        destination: protection),
            OverviewRow(id: "lockdown", title: "Lockdown",
                        state: lockdown ? "On" : "Off" + (s.autoLockdownOnCritical ? ", turns on after a critical finding" : ""),
                        isOn: lockdown, short: "Cut every connection except Allow rules and the local network.",
                        more: "Lockdown blocks everything that no Allow rule covers, apart from the local network. It can turn on by itself when a critical finding appears. You turn it off by hand.",
                        destination: protection),
        ])

        var detection: [OverviewRow] = []
        detection.append(OverviewRow(id: "protocols", title: "Protocol identification",
                                     state: s.inspectionEnabled ? "On, protocol mismatch block: \(onOff(s.inspectionBlocksMismatch).lowercased()), weak TLS block: \(onOff(s.inspectionBlocksWeakTls).lowercased())" : "Off",
                                     isOn: s.inspectionEnabled, short: "Name the protocol of each connection from its first bytes.",
                                     more: "eNGF reads the first bytes of each connection on this Mac to name its protocol. Nothing is decrypted. With the mismatch block on, a connection whose first bytes do not fit the port is ended. With the weak TLS block on, a connection whose server agrees on an old TLS version or a broken cipher suite is ended. IDS and IPS need this switched on.",
                                     destination: protection))
        detection.append(OverviewRow(id: "ids", title: "IDS: detect with inspection rules",
                                     state: s.intrusionDetection ? "On, ready rules on: \(usage.inspectionRulesOn)" : "Off",
                                     isOn: s.intrusionDetection, short: "Report connections whose first bytes match an inspection rule.",
                                     more: "Intrusion detection compares the first bytes of each connection with the inspection rules you enable and raises a finding on a match. It does not stop the connection. The ready rules and imported rules are listed in Settings, Protection, Inspection.",
                                     destination: protection))
        detection.append(OverviewRow(id: "ips", title: "IPS: drop on a match",
                                     state: s.intrusionPrevention ? "On, drop rules: \(usage.inspectionDropRules)" : "Off",
                                     isOn: s.intrusionPrevention, short: "End a connection when an inspection rule marked Drop matches it.",
                                     more: "Intrusion prevention ends a connection when a rule that you marked Drop matches it. Rules without the Drop mark only report. It needs inspection and detection on. Test a new Drop rule on detection first.",
                                     destination: protection))
        detection.append(OverviewRow(id: "tripwire", title: "Tripwire and attack pattern auto block",
                                     state: s.attackPatternAutoBlockEnabled
                                         ? "On, blocks last \(s.attackPatternAutoBlockTTLMinutes) min, canaries: \(onOff(s.tripwireCanariesEnabled).lowercased())"
                                         : "Off, patterns are only reported",
                                     isOn: s.attackPatternAutoBlockEnabled,
                                     short: "Block addresses behind confirmed attack patterns for a limited time.",
                                     more: "Port scans, connection bursts, password guessing and exfiltration bursts are always reported. With auto block on, eNGF also makes a temporary deny rule for the address. The rule ends by itself, so a false positive does not stay. Tripwire adds canary files and a decoy port.",
                                     destination: protection,
                                     uses: usage.autoBlockRules.map { ruleUse($0, "Temporary block") }, usesTitle: "Blocks in force"))
        detection.append(OverviewRow(id: "rates", title: "Connection rates and scan detection",
                                     state: ConfigurationUsage.rateSummary(s.connectionRates), isOn: s.connectionRates.isActive,
                                     short: "Warn or block when one program opens too many connections.",
                                     more: "When one program opens more new connections than the limit inside the window, eNGF warns or blocks its new connections for a set time. Scan detection reports one program probing many ports or hosts. Apple's own software is only warned about.",
                                     destination: protection,
                                     uses: usage.rateBlockRules.map { ruleUse($0, "Temporary block") }, usesTitle: "Blocks in force"))
        detection.append(OverviewRow(id: "baselines", title: "Volume baselines",
                                     state: onOff(s.volumeBaselineEnabled), isOn: s.volumeBaselineEnabled,
                                     short: "Learn the normal traffic volume of each app and report deviations.",
                                     more: "eNGF learns how much each program normally sends and receives, and raises a finding when a day is far outside that. It only reports.",
                                     destination: protection))
        detection.append(OverviewRow(id: "mitre", title: "MITRE ATT&CK tags",
                                     state: "Shown on \(securityAlerts.count) findings", isOn: !securityAlerts.isEmpty,
                                     short: "Findings carry the ATT&CK technique they correspond to.",
                                     more: "Each finding is tagged with a MITRE ATT&CK technique where one fits. The tag is shown on the finding in Detections and is added to exports, so it can be used in your own tools. There is nothing to configure for the tags themselves; the Forwarding and Audit section of Privacy & Data decides what is exported.",
                                     destination: .route(.detections)))

        let list = usage.lists.filter { $0.list.isEnabled }
        let dns = OverviewArea(title: "DNS", rows: [
            OverviewRow(id: "dns", title: "DNS protection",
                        state: s.dnsProtectionEnabled ? "On, \(s.dnsBlockedSuffixes.count) blocked names" : "Off", isOn: s.dnsProtectionEnabled,
                        short: "Answer DNS lookups through eNGF so they can be blocked and logged.",
                        more: "DNS protection runs a local proxy for DNS lookups. It can block names and record types, override answers and send lookups to an upstream resolver that you choose.",
                        destination: protection),
            OverviewRow(id: "encdns", title: "System encrypted DNS",
                        state: { if case .active = systemDNSState { return "On" }; if case .waiting = systemDNSState { return "Saved, waiting for you in System Settings" }; return "Off" }(),
                        isOn: { if case .active = systemDNSState { return true }; return false }(),
                        short: "Let macOS send its DNS lookups encrypted.",
                        more: "Offers macOS a DNS over HTTPS or DNS over TLS resolver. You finish switching it on in System Settings. DNS protection, when on, takes the lookups first.",
                        destination: protection),
            OverviewRow(id: "lists", title: "Blocklists and trackers",
                        state: "\(blocklists.filter(\.isEnabled).count) of \(blocklists.count) lists on, trackers \(isTrackerListBlocking ? "blocked" : "not blocked")",
                        isOn: isTrackerListBlocking || !list.isEmpty,
                        short: "Lists of servers that are blocked for every app or for chosen apps.",
                        more: "A blocklist blocks the servers on it. Allow rules can be made as exceptions to one list. Profiles choose which lists apply. Known Trackers is a built-in list.",
                        destination: .route(.blocklists),
                        uses: list.flatMap { item -> [OverviewRow.Use] in
                            let name = item.list.name
                            let open = OverviewRow.Use(id: "list-\(item.id)", title: name, detail: "\(item.list.entries.count) entries, \(item.references.count) exceptions or profiles") { [self] in
                                selectedBlocklistID = item.id; navigate(to: .blocklists) }
                            return [open] + item.references.map { ref in var use = referenceUse(ref); use.id = "\(item.id)-\(ref.id)"; use.detail = "\(name): \(use.detail)"; return use }
                        }, usesTitle: "Lists and what refers to them"),
        ])

        let traffic = OverviewArea(title: "Traffic control", rows: [
            OverviewRow(id: "limits", title: "Data limits",
                        state: usage.limitedApps.isEmpty ? "No application has a limit" : "\(usage.limitedApps.count) applications with a limit, warning at \(s.dataLimitWarningPercent) percent",
                        isOn: !usage.limitedApps.isEmpty,
                        short: "Daily data limits and speed limits are set per application.",
                        more: "Open an application in Applications and use the Limits card. A daily limit blocks new connections once the app has used that much since midnight. Speed limits slow TCP and need Route connections by rules.",
                        destination: .route(.applications),
                        uses: usage.limitedApps.map { limit in
                            OverviewRow.Use(id: "limit-\(limit.appID)", title: limit.app.name, detail: ConfigurationUsage.limitSummary(limit)) { [self] in navigate(to: .applications, search: limit.app.name) }
                        }, usesTitle: "Applications with limits"),
            OverviewRow(id: "routing", title: "Routing",
                        state: s.routingEnabled ? "On, \(usage.routedRules.count) rules route" : "Off", isOn: s.routingEnabled,
                        short: "Send the connections of Allow rules through an interface or a proxy.",
                        more: "With routing on, an Allow rule can send its connections through a network interface, a SOCKS5 proxy or an HTTP proxy. The route is chosen per rule, in the rule editor. Speed limits also need this on.",
                        destination: protection,
                        uses: usage.routedRules.map { rule in ruleUse(rule, rule.routeVia.map { "Via \(routeText($0))" } ?? "") }, usesTitle: "Rules that route"),
            OverviewRow(id: "killswitch", title: "VPN kill switch",
                        state: onOff(s.vpnKillSwitch), isOn: s.vpnKillSwitch,
                        short: "Block connections that do not go through a VPN.",
                        more: "With the kill switch on, connections outside a VPN are blocked, so nothing leaves the Mac in the clear when the VPN drops. Rules can also set a VPN policy of their own.",
                        destination: protection),
        ])

        let profilesArea = OverviewArea(title: "Profiles and schedules", rows: [
            OverviewRow(id: "profiles", title: "Profiles",
                        state: "\(profiles.count) profiles, active: \(activeProfile?.name ?? "none"), automatic switching \(onOff(s.switchProfilesAutomatically).lowercased())",
                        isOn: s.switchProfilesAutomatically,
                        short: "A profile sets the mode, the rule groups and the lists for a place or a time.",
                        more: "Profiles switch on by network, by VPN or by schedule. Each one chooses the operating mode, which rule groups are on and which blocklists apply.",
                        destination: .route(.profiles)),
            OverviewRow(id: "schedules", title: "Schedules",
                        state: "\(schedules.count) schedules, \(usage.schedules.count) in use", isOn: !usage.schedules.isEmpty,
                        short: "Time windows that rules, application groups and profiles can follow.",
                        more: "A schedule is a set of weekdays and time windows. A rule, an application group or a profile that uses it applies only while the schedule is open.",
                        destination: .route(.schedules),
                        uses: usage.schedules.flatMap { item in item.references.map { ref in var use = referenceUse(ref); use.id = "\(item.id)-\(ref.id)"; use.detail = "\(item.schedule.name): \(use.detail)"; return use } },
                        usesTitle: "Used with"),
        ])

        let alerts = OverviewArea(title: "Alerts", rows: [
            OverviewRow(id: "alerts", title: "Connection alerts",
                        state: s.showAlerts ? "On, unanswered after \(s.alertTimeout) s: \(s.allowUnanswered ? "allowed" : "denied")" : "Off",
                        isOn: s.showAlerts, short: "Ask about connections that no rule decides.",
                        more: "An alert asks you to allow or deny a connection. An alert that stays unanswered ends after the timeout and is allowed or denied as chosen here.",
                        destination: .settings(.alerts)),
            OverviewRow(id: "notify", title: "Notifications and webhook",
                        state: "Notifications \(onOff(s.notificationsEnabled).lowercased()), webhook \(s.webhookURL.isEmpty ? "not set" : "set")",
                        isOn: s.notificationsEnabled || !s.webhookURL.isEmpty,
                        short: "Where findings and prompts are announced.",
                        more: "Notifications appear on this Mac. A webhook sends findings to a chat service that you choose. Nothing is sent unless you set the address.",
                        destination: .settings(.alerts)),
        ])

        let data = OverviewArea(title: "Data", rows: [
            OverviewRow(id: "history", title: "History retention",
                        state: "Connection history kept \(s.historyRetentionDays) days", isOn: true,
                        short: "How long the connection history is kept on this Mac.",
                        more: "Older history is deleted. It is kept on this Mac only.", destination: .settings(.data)),
            OverviewRow(id: "reports", title: "Reports",
                        state: s.reportSchedule.title, isOn: s.reportSchedule != .off,
                        short: "A PDF summary written to a folder on a schedule.",
                        more: "A daily or weekly PDF with totals, top apps, blocks by rule and findings, written while eNGF runs. Nothing is sent anywhere.",
                        destination: .settings(.data)),
            OverviewRow(id: "forwarding", title: "Forwarding and audit",
                        state: s.syslogTarget.isEmpty ? "No syslog server" : "Syslog on", isOn: !s.syslogTarget.isEmpty,
                        short: "Send the audit log and findings, with ATT&CK tags, to a syslog server.",
                        more: "Findings and audit entries can be forwarded to a syslog server that you name. Findings carry their MITRE ATT&CK tag. Off until you set a server.",
                        destination: .settings(.data)),
            OverviewRow(id: "lastChange", title: "Last configuration change",
                        state: TamperText.lastChange(lastConfigurationChange), isOn: lastConfigurationChange != nil,
                        short: "When and what was last changed in rules, settings or profiles.",
                        more: "The newest change to the rules, the settings or the profiles made on this Mac, read from the audit log. A change you did not make is a reason to look at the audit log in Settings, Privacy & Data.",
                        destination: .settings(.data)),
            OverviewRow(id: "selfCheck", title: "Self check",
                        state: TamperText.selfCheck(selfCheckOutcome), isOn: selfCheckOutcome == .passed,
                        short: "Whether eNGF's own signature and filter extension were verified at launch.",
                        more: "At launch eNGF checks the code signature of the app and of its filter extension and that the extension that runs has the version of the app. A failure raises a critical finding. Builds without a team identifier are not checked.",
                        destination: .route(.detections)),
            OverviewRow(id: "snapshots", title: "Snapshots and backups",
                        state: s.keepDailyBackups ? "Daily backups on" : "Daily backups off", isOn: s.keepDailyBackups,
                        short: "Named copies of the setup, and automatic daily backups.",
                        more: "A snapshot saves rules, profiles, lists and settings under a name so you can compare and restore them. One is saved before a restore or an import.",
                        destination: .settings(.data)),
        ])

        return [filtering, OverviewArea(title: "Detection and Prevention", rows: detection), dns, traffic, profilesArea, alerts, data]
    }
}
