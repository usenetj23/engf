import Testing
import Foundation
@testable import ENGFCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)

private func alert(_ kind: SecurityAlertKind, _ severity: AlertSeverity, _ entity: String, app: String = "Safari") -> SecurityAlert {
    SecurityAlert(kind: kind, severity: severity, message: "m", entity: entity, appNames: [app], occurredAt: now)
}

private func flow(_ host: String, app: String = "Safari", bundle: String? = nil, denied: Bool = false, count: Int = 1,
                  country: String? = nil, port: UInt16 = 443) -> Connection {
    var endpoint = Endpoint(host: host, ip: "203.0.113.9", port: port, transport: .tcp)
    if let country { endpoint.geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1) }
    let identity = AppIdentity(name: app, bundleID: bundle, path: "/Applications/\(app).app",
                               signing: bundle?.hasPrefix(FilterIPC.appBundleID) ?? false ? OwnSignature.fixtureSigning : CodeSigning(kind: .unsigned))
    let verdict = denied ? Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "t") : Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "t")
    return Connection(app: identity, endpoint: endpoint, bytesSent: 10, bytesReceived: 10, connectionCount: count,
                      firstSeen: now.addingTimeInterval(-600), lastSeen: now, verdict: verdict).reported()
}

private func allowRule(app: AppMatcher = .any, server: ServerMatcher = .any, port: PortMatcher = .any, enabled: Bool = true) -> Rule {
    Rule(action: .allow, condition: RuleCondition(app: app, server: server, port: port), isEnabled: enabled, groupID: UUID())
}

private let strongPosture = AuditPosture(status: .active, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 3, settingsLocked: true)

@Suite("Security audit")
struct AuditEngineTests {
    @Test("Posture adds up to 85 and the score is posture plus findings")
    func maximumPosture() {
        let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: strongPosture, now: now)
        #expect(audit.postureScore == 85)
        #expect(audit.findingsScore == 0)
        #expect(audit.score == 85)
        #expect(audit.posture.reduce(0) { $0 + $1.maxPoints } == 85)
        #expect(audit.posture.allSatisfy { !$0.rule.isEmpty })
    }

    @Test("Posture lines: mode, incoming default, blocklists, lock and waiting alerts each earn their points")
    func postureLines() {
        func points(_ p: AuditPosture, _ id: String) -> Double {
            AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).posture.first { $0.id == id }?.points ?? -1
        }
        var p = strongPosture
        p.mode = .alert; #expect(points(p, "mode") == 12)
        p.mode = .silentAllow; #expect(points(p, "mode") == 0)
        p.lockdown = true; #expect(points(p, "mode") == 15); #expect(points(p, "incoming") == 10)
        p.lockdown = false; p.incomingDefault = .allow; #expect(points(p, "incoming") == 0)
        p.enabledBlocklists = 0; #expect(points(p, "blocklists") == 0)
        p.enabledBlocklists = 2; #expect(points(p, "blocklists") == 5)
        p.settingsLocked = false; #expect(points(p, "lock") == 0)
        p.unansweredAlerts = 2; #expect(points(p, "unanswered") == 3)
        p.unansweredAlerts = 12; #expect(points(p, "unanswered") == 0)
    }

    @Test("An outdated subscription counts half in the blocklists line, within its 8 points")
    func staleBlocklistsCountHalf() {
        func line(_ p: AuditPosture) -> AuditLine? {
            AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).posture.first { $0.id == "blocklists" }
        }
        var p = strongPosture
        p.enabledBlocklists = 6; p.staleBlocklistNames = ["Feed"]
        #expect(line(p)?.points == 7)
        #expect(line(p)?.detail == "6 enabled, 1 outdated")
        #expect(line(p)?.examples == ["Feed"])
        p.enabledBlocklists = 3; p.staleBlocklistNames = ["A", "B", "C"]
        #expect(line(p)?.points == 4)
        p.enabledBlocklists = 1; p.staleBlocklistNames = ["A"]
        #expect(line(p)?.points == 3)
        p.staleBlocklistNames = []
        #expect(line(p)?.points == 5)
        #expect(line(p)?.detail == "1 enabled")
        p.staleBlocklistNames = ["A"]
        #expect(AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).recommendations.contains { $0.text.contains("outdated") })
    }

    @Test("A subscription is outdated after a failed download or twice its interval, at least 14 days; files and built-in lists never")
    func blocklistStaleness() throws {
        let checked = now.addingTimeInterval(-10 * 86_400)
        var list = Blocklist(name: "Feed", source: .remote(url: try #require(URL(string: "https://lists.example/feed.txt"))))
        #expect(!BlocklistDownload.isStale(list, now: now))
        list.checkedAt = checked
        #expect(!BlocklistDownload.isStale(list, now: now))
        #expect(BlocklistDownload.isStale(list, now: checked.addingTimeInterval(14 * 86_400 + 1)))
        list.lastError = "The server answered with status 404."
        #expect(BlocklistDownload.isStale(list, now: now))
        list.lastError = nil
        list.subscriptionInterval = 86_400
        #expect(!BlocklistDownload.isStale(list, now: now))
        list.subscriptionInterval = 30 * 86_400
        #expect(!BlocklistDownload.isStale(list, now: checked.addingTimeInterval(59 * 86_400)))
        list.chosenInterval = 7 * 86_400
        #expect(BlocklistDownload.isStale(list, now: checked.addingTimeInterval(15 * 86_400)))
        var file = Blocklist(name: "File", source: .imported(path: "/tmp/list.txt"))
        file.lastError = "x"; file.checkedAt = .distantPast
        #expect(!BlocklistDownload.isStale(file, now: now))
        #expect(!BlocklistDownload.isStale(Blocklist(name: "Built in", source: .builtIn(version: 1)), now: now))
    }

    @Test("Rules to review is an information line: no points, shown only when Tidy Up found something")
    func rulesToReviewLine() {
        var p = strongPosture
        #expect(!AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).posture.contains { $0.id == AuditPostureEngine.rulesToReviewID })
        p.ruleReview = RuleReview(rules: 4, findings: ["Unused 3", "Redundant 1"])
        let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now)
        let line = audit.posture.first { $0.id == AuditPostureEngine.rulesToReviewID }
        #expect(line?.detail == "4 rules")
        #expect(line?.points == 0 && line?.maxPoints == 0)
        #expect(line?.examples == ["Unused 3", "Redundant 1"])
        #expect(audit.postureScore == 85)
    }

    @Test("Syslog over UDP or TCP to a public server is an information line; TLS, local servers and names are not")
    func plainSyslogLine() {
        func line(_ host: String?, _ transport: SyslogTransport) -> AuditLine? {
            var p = strongPosture; p.syslogHost = host; p.syslogTransport = transport
            return AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).posture.first { $0.id == "syslogPlain" }
        }
        #expect(line("203.0.113.5", .udp)?.detail == "UDP to 203.0.113.5")
        #expect(line("logs.example.com", .tcp)?.points == 0)
        #expect(line("logs.example.com", .tcp)?.maxPoints == 0)
        #expect(line("2001:db8::5", .udp) != nil)
        for outside in ["100.63.255.255", "100.128.0.1", "::ffff:203.0.113.5"] {
            #expect(line(outside, .udp) != nil, "\(outside)")
        }
        #expect(line("203.0.113.5", .tls) == nil)
        #expect(line(nil, .udp) == nil)
        for local in ["192.168.1.10", "10.0.0.2", "172.20.1.1", "127.0.0.1", "::1", "fe80::1", "fd00::2", "169.254.3.4",
                      "nas", "siem.local", "logs.home.arpa", "box.lan", "localhost", "syslog.corp.internal",
                      "100.64.0.1", "100.101.102.103", "100.127.255.254", "::ffff:10.0.0.2", "[::ffff:192.168.1.5]",
                      "fd7a:115c:a1e0::1", "siem.corp", "nas.home", "logs.intranet"] {
            #expect(line(local, .udp) == nil, "\(local)")
        }
        var p = strongPosture; p.syslogHost = "203.0.113.5"
        #expect(AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).postureScore == 85)
    }

    @Test("DNS Protection is an information line, shown only while it is turned on")
    func dnsProtectionLine() throws {
        func line(_ state: DNSProtectionAudit?) -> AuditLine? {
            var p = strongPosture
            p.dnsProtection = state
            let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now)
            #expect(audit.postureScore == 85)
            return audit.posture.first { $0.id == "dnsProtection" }
        }
        #expect(line(nil) == nil)
        let off = try #require(line(.off))
        #expect(off.detail == "Not running" && off.points == 0 && off.maxPoints == 0)
        #expect(try #require(line(.on)).detail == "On, no bypass seen")
        let all = try #require(line(.bypassed(systemLookups: true, programs: ["dropper"], browsers: ["Brave Browser", "Google Chrome"])))
        #expect(all.detail == "Bypassed by system lookups, 1 program, 2 browsers")
        #expect(all.examples == ["dropper", "Brave Browser", "Google Chrome"])
        #expect(try #require(line(.bypassed(systemLookups: true, programs: [], browsers: []))).detail == "Bypassed by system lookups")
        #expect(try #require(line(.bypassed(systemLookups: false, programs: [], browsers: ["Google Chrome"]))).detail == "Bypassed by 1 browser")
        var p = strongPosture; p.dnsProtection = .on
        let ids = AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).posture.map(\.id)
        #expect(ids.last == "dnsProtection")
    }

    @Test("DNS Protection's state: off without the proxy, bypassed by system lookups, programs' or browsers' own DoH, else on")
    func dnsProtectionState() {
        let browser = alert(.appDoH, .info, "browser:dns.google", app: "Google Chrome")
        let program = alert(.appDoH, .warning, "dns.google", app: "dropper")
        #expect(DNSProtectionAudit(proxyActive: false, systemBypassed: true, dohFindings: [browser]) == .off)
        #expect(DNSProtectionAudit(proxyActive: true, systemBypassed: false, dohFindings: []) == .on)
        #expect(DNSProtectionAudit(proxyActive: true, systemBypassed: true, dohFindings: [])
                == .bypassed(systemLookups: true, programs: [], browsers: []))
        #expect(DNSProtectionAudit(proxyActive: true, systemBypassed: false, dohFindings: [program])
                == .bypassed(systemLookups: false, programs: ["dropper"], browsers: []))
        #expect(DNSProtectionAudit(proxyActive: true, systemBypassed: false, dohFindings: [browser, browser, program])
                == .bypassed(systemLookups: false, programs: ["dropper"], browsers: ["Google Chrome"]))
    }

    @Test("A filter that is off, paused or only monitoring earns nothing, and no other line counts")
    func notEnforcing() {
        for p in [AuditPosture(status: .monitoringOnly, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 6, settingsLocked: true),
                  AuditPosture(status: .active, monitorOnly: true, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 6),
                  AuditPosture(status: .active, paused: true, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 6),
                  AuditPosture(status: .off, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 6)] {
            let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now)
            #expect(audit.postureScore == 0)
            #expect(audit.recommendations.first?.level == .high)
        }
    }

    @Test("Findings of info severity weigh nothing")
    func infoWeighsNothing() {
        let audit = AuditEngine.evaluate(alerts: (0..<50).map { alert(.mlAnomaly, .info, "h\($0)") }, connections: [], posture: strongPosture, now: now)
        #expect(audit.findingsScore == 0)
    }

    @Test("The same finding is a minus when allowed and the same size plus when every connection was denied")
    func blockingCountsAsPlus() {
        let a = alert(.threatHit, .critical, "bad.example")
        let allowed = AuditEngine.evaluate(alerts: [a], connections: [flow("bad.example")], posture: strongPosture, now: now)
        let blocked = AuditEngine.evaluate(alerts: [a], connections: [flow("bad.example", denied: true)], posture: strongPosture, now: now)
        #expect(allowed.findingsScore == -12)
        #expect(blocked.findingsScore == 12)
        #expect(blocked.score == 97)
        #expect(blocked.blockedFindings == 1)
    }

    @Test("A mixed finding splits by the share of connections denied")
    func mixedSplit() {
        let a = alert(.suspiciousPort, .critical, "x.example")
        let conns = [flow("x.example", denied: true, count: 3), flow("x.example", app: "Other", count: 1)]
        let audit = AuditEngine.evaluate(alerts: [a], connections: conns, posture: strongPosture, now: now)
        #expect(audit.findingsScore == 4)
    }

    @Test("Repeated blocks are positive evidence, bounded at 15 so they cannot hide a weak posture")
    func repeatedBlocksArePositive() {
        let alerts = (0..<16).map { alert(.repeatedBlock, .warning, "h\($0).example") }
        let conns = (0..<16).map { flow("h\($0).example", denied: true, count: 6) }
        let weak = AuditPosture(status: .active, mode: .silentAllow, incomingDefault: .allow)
        let audit = AuditEngine.evaluate(alerts: alerts, connections: conns, posture: weak, now: now)
        #expect(audit.findingsScore == 15)
        #expect(audit.postureScore == 30 + 14 + 5)
        #expect(audit.score == 64)
        #expect(AuditEngine.evaluate(alerts: alerts, connections: conns, posture: strongPosture, now: now).score == 100)
    }

    @Test("Minus is capped at 40 overall and 15 per kind, and the score stays within 0 and 100")
    func caps() {
        let kinds: [SecurityAlertKind] = [.threatHit, .killchain, .dnsTunnel, .suspiciousPort]
        var alerts: [SecurityAlert] = []
        for kind in kinds { for i in 0..<10 { alerts.append(alert(kind, .critical, "\(kind.rawValue)\(i)")) } }
        let one = AuditEngine.evaluate(alerts: (0..<10).map { alert(.threatHit, .critical, "t\($0)") }, connections: [], posture: strongPosture, now: now)
        #expect(one.findingsScore == -15)
        let all = AuditEngine.evaluate(alerts: alerts, connections: [], posture: strongPosture, now: now)
        #expect(all.findingsScore == -40)
        #expect(all.score == 45)
        let none = AuditEngine.evaluate(alerts: alerts, connections: [], posture: AuditPosture(status: .off), now: now)
        #expect(none.score == 0)
    }

    @Test("Rules allowing any server are listed, heaviest first, and a shared system helper weighs more")
    func anyServerRules() {
        let webkit = AppMatcher.app(AppRef(name: "WebKit Networking", bundleID: "com.apple.WebKit.Networking"))
        let ordinary = AppMatcher.app(AppRef(name: "Chrome", bundleID: "com.google.Chrome"))
        let curl = AppMatcher.app(AppRef(name: "curl", path: "/usr/bin/curl"))
        let rules = [
            allowRule(app: ordinary, port: .single(443)),
            allowRule(app: curl, port: .single(443)),
            allowRule(app: ordinary, port: .single(8080)),
            allowRule(app: ordinary, port: .any),
            allowRule(app: webkit, port: .single(443)),
            allowRule(app: webkit, port: .any),
            allowRule(app: .any, port: .any),
            allowRule(app: ordinary, server: .domain("example.com")),
            allowRule(app: ordinary, enabled: false),
        ]
        var p = strongPosture; p.rules = rules
        let audit = AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now)
        #expect(audit.anyServerRules.map(\.weight) == [9, 6, 3, 1.5, 0.5, 0.5])
        #expect(audit.anyServerRules.first?.reason.contains("every program") == true)
        #expect(audit.anyServerRules.contains { $0.reason.contains("command-line tool") })
        #expect(audit.posture.first { $0.id == "anyServer" }?.points == 5)
        #expect(audit.activeRules == 8)
    }

    @Test("Browsers, signed apps and macOS daemons on 80 or 443 are ordinary web traffic, not exposure")
    func webPortRulesOfOneProgramAreNotExposure() {
        func exposure(_ rules: [Rule]) -> [AnyServerRule] {
            var p = strongPosture
            p.rules = rules
            return AuditEngine.evaluate(alerts: [], connections: [], posture: p, now: now).anyServerRules
        }
        let programs = [
            AppRef(name: "Zen", bundleID: "app.zen-browser.zen"),
            AppRef(name: "OneDrive", bundleID: "com.microsoft.OneDrive-mac"),
            AppRef(name: "trustd", path: "/usr/libexec/trustd"),
            AppRef(name: "cloudd", path: "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd"),
        ]
        let web = programs.flatMap { [allowRule(app: .app($0), port: .single(443)), allowRule(app: .app($0), port: .single(80))] }
        #expect(exposure(web).isEmpty)
        let shared = [allowRule(app: .app(AppRef(name: "nsurlsessiond", path: "/usr/libexec/nsurlsessiond")), port: .single(443)),
                      allowRule(app: .app(AppRef(name: "python3", path: "/opt/homebrew/bin/python3")), port: .single(443))]
        #expect(exposure(shared).map(\.weight) == [0.5, 0.5])
        #expect(exposure([allowRule(app: .app(programs[0]), port: .single(8443))]).map(\.weight) == [1.5])
    }

    @Test("High-risk countries leave out blocked hosts, CDN cache hosts and eNGF's own tools")
    func riskyCountries() {
        let conns = [
            flow("news.example", country: "RU"),
            flow("blocked.example", denied: true, country: "RU"),
            flow("rr4---sn-x.googlevideo.com", country: "RU"),
            flow("77.88.8.8", app: "eNGF", bundle: FilterIPC.appBundleID, country: "RU"),
        ]
        let audit = AuditEngine.evaluate(alerts: [], connections: conns, posture: strongPosture, now: now)
        #expect(audit.highRiskHosts == ["news.example"])
        #expect(audit.findings.first { $0.id == "risky-countries" }?.points == -0.5)
    }

    @Test("Fixture shaped like the measurement: 13 under the old formula, a posture based score now")
    func measuredFixture() {
        var oldAlerts: [SecurityAlert] = []
        for i in 0..<505 { oldAlerts.append(alert(.mlAnomaly, .warning, "ml\(i).example")) }
        for i in 0..<80 { oldAlerts.append(alert(.dga, .warning, "dga\(i).blob.core.windows.net")) }
        for i in 0..<10 { oldAlerts.append(alert(.threatHit, .critical, "cdn\(i).example")) }
        for i in 0..<18 { oldAlerts.append(alert(.threatHit, .warning, "cdnw\(i).example")) }
        for i in 0..<16 { oldAlerts.append(alert(.repeatedBlock, .warning, "blk\(i).example")) }
        for i in 0..<7 { oldAlerts.append(alert(.watchlistHit, .warning, "rr\(i).googlevideo.com")) }
        let warnings = oldAlerts.filter { $0.severity == .warning }.count
        let oldScore = 100 - min(60, 8 * 10) - min(20, warnings) - min(10, 7)
        #expect(oldScore == 13)

        var rules: [Rule] = []
        let chrome = AppMatcher.app(AppRef(name: "Chrome", bundleID: "com.google.Chrome"))
        let curl = AppMatcher.app(AppRef(name: "curl", path: "/usr/bin/curl"))
        for _ in 0..<100 { rules.append(allowRule(app: curl, port: .single(443))) }
        for _ in 0..<10 { rules.append(allowRule(app: chrome, port: .any)) }
        let posture = AuditPosture(status: .active, mode: .alert, incomingDefault: .deny, enabledBlocklists: 6, rules: rules)

        var conns: [Connection] = (0..<16).map { flow("blk\($0).example", denied: true, count: 6) }
        conns += (0..<7).map { flow("cdn\($0).example", denied: true) }
        let uncalibrated = AuditEngine.evaluate(alerts: oldAlerts, connections: conns, posture: posture, now: now)
        #expect(uncalibrated.postureScore == 30 + 12 + 10 + 8 + 0 + 0 + 5)
        #expect(uncalibrated.findingsScore < 0)

        var calibrated: [SecurityAlert] = []
        for i in 0..<5 { calibrated.append(alert(.mlAnomaly, .info, "ml\(i).example")) }
        for i in 0..<28 { calibrated.append(alert(.threatHit, .info, "cdn\(i).example")) }
        for i in 0..<16 { calibrated.append(alert(.repeatedBlock, .warning, "blk\(i).example")) }
        for i in 0..<7 { calibrated.append(alert(.watchlistHit, .info, "rr\(i).googlevideo.com")) }
        let after = AuditEngine.evaluate(alerts: calibrated, connections: conns, posture: posture, now: now)
        #expect(after.findingsScore == 15)
        #expect(after.score == after.postureScore + 15)
        #expect(after.score > 60)
    }
}
