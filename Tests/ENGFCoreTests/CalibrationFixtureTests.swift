import Testing
import Foundation
@testable import ENGFCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)
private let MB: UInt64 = 1_048_576

private func app(_ name: String, bundle: String? = nil, signing: CodeSigning = .developer("Dev", team: "TEAM123456")) -> AppIdentity {
    AppIdentity(name: name, bundleID: bundle, path: "/Applications/\(name).app/Contents/MacOS/\(name)",
                signing: name == "eNGF" || (bundle?.hasPrefix(FilterIPC.appBundleID) ?? false) ? OwnSignature.fixtureSigning : signing)
}

private func flow(_ app: AppIdentity, host: String?, ip: String = "203.0.113.9", port: UInt16 = 443, country: String? = nil,
                  sent: UInt64 = 2_000, count: Int = 1, span: TimeInterval = 600, ruleID: UUID? = nil) -> Connection {
    var endpoint = Endpoint(host: host, ip: ip, port: port, transport: .tcp)
    if let country { endpoint.geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1) }
    let source: Verdict.Source = ruleID.map { .rule($0) } ?? .modeDefault(.silentAllow)
    return Connection(app: app, endpoint: endpoint, bytesSent: sent, bytesReceived: 5_000, connectionCount: count,
                      firstSeen: now.addingTimeInterval(-span), lastSeen: now, verdict: Verdict(action: .allow, source: source, reason: "t"))
}

private func beacon(_ app: AppIdentity, _ host: String, ruleID: UUID? = nil) -> Connection {
    flow(app, host: host, count: 50, span: 39 * 49, ruleID: ruleID)
}

private func hostRule(app: AppMatcher, server: ServerMatcher) -> Rule {
    Rule(action: .allow, condition: RuleCondition(app: app, server: server), groupID: UUID())
}

private let apple = CodeSigning.apple
private func curlRef() -> AppMatcher { .app(AppRef(name: "curl", path: "/usr/bin/curl")) }
private func kinds(_ alerts: [SecurityAlert], _ kind: SecurityAlertKind, atLeast s: AlertSeverity = .warning) -> [SecurityAlert] {
    alerts.filter { $0.kind == kind && $0.severity >= s }
}

private let dgaHosts = [
    "api-spotlight-aeun1b.smoot.apple.com", "p138-fmipmobile.icloud.com", "downloaddispatch.itunes.apple.com",
    "drivefrontend-pa.clients6.google.com", "content-signature-2.cdn.mozilla.net", "cdn.przegladsportowy.onet.pl",
    "frstd1-edge-bx-001.aaplimg.com", "fd9637750482.w.hcaptcha.com", "matchpal-live-2rsl6-0-0-1025-webview.devvit.net",
    "5092267.fs1.hubspotusercontent-na1.net", "pub-055fd319354b4735b0b405e341aa4a9a.r2.dev",
    "sdmntprkoreacentral.oaiusercontent.com", "www.digitale-gesellschaft.ch", "prodregistryv2.org",
    "zohomcp-development.zohostratus.com", "recommendations-onet.aureus.ringpublishing.com",
    "ohttp-relay1.fastly-edge.com", "smp-device-content.apple.com",
]

@Suite("Calibration on the measured Mac")
struct CalibrationFixtureTests {
    private func benignFlows() -> (flows: [Connection], rules: [Rule]) {
        let safari = app("Safari", bundle: "com.apple.Safari", signing: apple)
        var flows: [Connection] = dgaHosts.map { flow(safari, host: $0) }
        let curlRule = hostRule(app: curlRef(), server: .host("ifconfig.me"))
        flows.append(beacon(app("claude"), "api.anthropic.com"))
        flows.append(beacon(app("node"), "registry.npmjs.org"))
        flows.append(beacon(app("python3.14"), "slack.com"))
        flows.append(beacon(app("Microsoft AutoUpdate"), "res.public.onecdn.static.microsoft"))
        flows.append(beacon(app("curl"), "ifconfig.me", ruleID: curlRule.id))
        flows.append(flow(app("notarytool", signing: apple), host: "notary-submissions-prod.s3-accelerate.amazonaws.com", sent: 1951 * MB))
        flows.append(flow(app("networkQuality", signing: apple), host: "usscz2-edge-bx-012.aaplimg.com", sent: 320 * MB))
        flows.append(flow(.kernel, host: nil, ip: "212.160.202.74", sent: 133 * MB))
        flows.append(flow(app("nsurlsessiond", signing: apple), host: "gateway.icloud.com", sent: 90 * MB))
        flows.append(flow(app("dataaccessd", signing: apple), host: "calendar.google.com", sent: 60 * MB))
        flows.append(flow(app("OneDrive"), host: "contoso-my.sharepoint.com", sent: 808 * MB))
        flows.append(flow(app("claude"), host: "api.anthropic.com", port: 8443, sent: 117 * MB))
        flows.append(flow(app("eNGF"), host: "dns.yandex.com", ip: "77.88.8.8", country: "RU"))
        flows.append(flow(safari, host: "rr1---sn-2of5f5-5i.c.youtube.com", ip: "203.0.113.77", country: "RU"))
        return (flows, [curlRule])
    }

    private func verdictFlow() -> Connection {
        flow(app("Safari", signing: apple), host: nil, ip: "185.199.108.133")
    }

    @Test("Nothing benign of the measured Mac is a warning or worse")
    func realMacCalibration() {
        let (flows, rules) = benignFlows()
        let github = verdictFlow()
        let verdicts = ["185.199.108.133": ThreatIntelVerdict(ip: "185.199.108.133", provider: .abuseipdb, status: .suspicious, score: 39,
                                                              detail: "confidence 39%, 3 reports, GitHub, Inc., Content Delivery Network", checkedAt: now)]
        let alerts = SecurityAlertEngine.evaluate(connections: flows + [github], threatVerdicts: verdicts, rules: rules, now: now)
        let bad = alerts.filter { $0.severity >= .warning }
        #expect(bad.isEmpty, "\(bad.map { "\($0.kind.rawValue) \($0.entity) \($0.message)" })")
    }

    @Test("Each DGA name of the measurement stays quiet")
    func benignNames() {
        for host in dgaHosts { #expect(DGADetector.score(host: host) == nil, "\(host)") }
    }

    @Test("Generated registrable names still flag, whatever the subdomain")
    func generatedStillFlag() {
        for host in ["xjw3k9qpzt7v.com", "qmzkrtvbxlwp.net", "a8f3kd92mxq0z.info", "www.xjw3k9qpzt7v.com", "cdn.api.qmzkrtvbxlwp.net"] {
            #expect(DGADetector.score(host: host) != nil, "\(host)")
        }
        let alerts = SecurityAlertEngine.evaluate(connections: [flow(app("Safari"), host: "xjw3k9qpzt7v.com")], now: now)
        #expect(kinds(alerts, .dga).count == 1)
    }

    @Test("A random subdomain under an ordinary registrable name is not judged")
    func randomSubdomainIgnored() {
        #expect(DGADetector.score(host: "xjw3k9qpzt7v.example.com") == nil)
    }

    @Test("Beaconing: known services and rule-allowed hosts are info, unknown destinations stay warnings")
    func beaconing() {
        let rule = hostRule(app: curlRef(), server: .host("ifconfig.me"))
        let anyServer = hostRule(app: curlRef(), server: .any)
        let allowed = beacon(app("curl"), "ifconfig.me", ruleID: rule.id)
        let viaAnyRule = beacon(app("curl"), "ifconfig.me", ruleID: anyServer.id)
        let unknown = beacon(app("Zen"), "forums-tags.cisco.com")
        let evil = beacon(app("updater"), "c2.bad-example.net")
        let alerts = SecurityAlertEngine.evaluate(connections: [allowed, unknown, evil], rules: [rule], now: now)
        #expect(alerts.first { $0.kind == .beacon && $0.entity == "ifconfig.me" }?.severity == .info)
        #expect(alerts.first { $0.kind == .beacon && $0.entity == "forums-tags.cisco.com" }?.severity == .warning)
        #expect(alerts.first { $0.kind == .beacon && $0.entity == "c2.bad-example.net" }?.severity == .warning)
        let broad = SecurityAlertEngine.evaluate(connections: [viaAnyRule], rules: [anyServer], now: now)
        #expect(broad.first { $0.kind == .beacon }?.severity == .warning)
        var off = rule; off.isEnabled = false
        #expect(SecurityAlertEngine.evaluate(connections: [allowed], rules: [off], now: now).first { $0.kind == .beacon }?.severity == .warning)
    }

    @Test("Beaconing: an AI agent to a provider is info, a stranger to the same provider is not")
    func beaconingAI() {
        let agent = SecurityAlertEngine.evaluate(connections: [beacon(app("claude"), "api.anthropic.com")], now: now)
        #expect(agent.first { $0.kind == .beacon }?.severity == .info)
        let other = SecurityAlertEngine.evaluate(connections: [beacon(app("updater"), "api.anthropic.com")], now: now)
        #expect(other.first { $0.kind == .beacon }?.severity == .warning)
    }

    @Test("Uploads: expected ones are info, others stay warnings")
    func uploads() {
        func severity(_ c: Connection) -> AlertSeverity? {
            SecurityAlertEngine.evaluate(connections: [c], now: now).first { $0.kind == .uploadSpike }?.severity
        }
        #expect(severity(flow(app("OneDrive"), host: "contoso-my.sharepoint.com", sent: 808 * MB)) == .info)
        #expect(severity(flow(app("OneDrive", signing: .adHoc), host: "contoso-my.sharepoint.com", sent: 808 * MB)) == .warning)
        #expect(severity(flow(app("OneDrive"), host: "paste.example.org", sent: 808 * MB)) == .warning)
        #expect(severity(flow(app("networkQuality", signing: apple), host: "usscz2.aaplimg.com", sent: 320 * MB)) == .info)
        #expect(severity(flow(app("networkQuality", signing: .adHoc), host: "usscz2.aaplimg.com", sent: 320 * MB)) == .warning)
        #expect(severity(flow(app("networkQuality", signing: apple), host: "drop.example.org", sent: 320 * MB)) == .warning)
        #expect(severity(flow(app("unknown-tool"), host: nil, ip: "198.51.100.4", sent: 500 * MB)) == .warning)
        #expect(severity(flow(app("claude"), host: "api.anthropic.com", sent: 117 * MB)) == .info)
        #expect(severity(flow(app("claude"), host: "paste.example.org", sent: 117 * MB)) == .warning)
        #expect(severity(flow(.kernel, host: nil, ip: "212.160.202.74", sent: 133 * MB)) == .info)
    }

    @Test("Watchlist: YouTube cache nodes under c.youtube.com are info, a real host in the country stays a warning")
    func watchlist() {
        let safari = app("Safari")
        let alerts = SecurityAlertEngine.evaluate(connections: [
            flow(safari, host: "rr1---sn-2of5f5-5i.c.youtube.com", ip: "203.0.113.77", country: "RU"),
            flow(safari, host: "news.example", ip: "203.0.113.78", country: "RU"),
        ], now: now)
        #expect(alerts.first { $0.kind == .watchlistHit && $0.entity.hasSuffix("c.youtube.com") }?.severity == .info)
        #expect(alerts.first { $0.kind == .watchlistHit && $0.entity == "news.example" }?.severity == .warning)
    }

    @Test("Own DNS Benchmark traffic is left out even when the build has another identifier; another process is not")
    func ownBenchmark() {
        let own = flow(app("eNGF"), host: "dns.yandex.com", ip: "77.88.8.8", country: "RU")
        let other = flow(app("Zen"), host: "dns.yandex.com", ip: "77.88.8.8", country: "RU")
        let notResolver = flow(app("eNGF"), host: "tracker.example", ip: "203.0.113.5", country: "RU")
        #expect(SecurityAlertEngine.evaluate(connections: [own], now: now).filter { $0.kind == .watchlistHit }.isEmpty)
        #expect(!SecurityAlertEngine.evaluate(connections: [other], now: now).filter { $0.kind == .watchlistHit }.isEmpty)
        #expect(!SecurityAlertEngine.evaluate(connections: [notResolver], now: now).filter { $0.kind == .watchlistHit }.isEmpty)
        let byBundle = flow(app("anything", bundle: FilterIPC.appBundleID), host: "dns.yandex.com", ip: "77.88.8.8", country: "RU")
        #expect(SecurityAlertEngine.evaluate(connections: [byBundle], now: now).isEmpty)
    }

    @Test("Threat intel: weak suspicious verdicts and shared CDN addresses are info, a strong malicious verdict is critical")
    func threat() {
        func severity(ip: String, host: String?, _ status: ThreatIntelVerdict.Status, _ score: Int, _ detail: String) -> AlertSeverity? {
            let c = flow(app("Safari"), host: host, ip: ip)
            let v = ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: status, score: score, detail: detail, checkedAt: now)
            return SecurityAlertEngine.evaluate(connections: [c], threatVerdicts: [ip: v], now: now).first { $0.kind == .threatHit }?.severity
        }
        let cdn = "confidence 39%, 3 reports, GitHub, Inc., Content Delivery Network"
        #expect(severity(ip: "185.199.108.133", host: nil, .suspicious, 39, cdn) == .info)
        #expect(severity(ip: "185.199.108.133", host: nil, .suspicious, 48, cdn) == .info)
        #expect(severity(ip: "203.0.113.50", host: "x.example", .suspicious, 48, "confidence 48%, ISP") == .info)
        #expect(severity(ip: "203.0.113.50", host: "x.example", .suspicious, 55, "confidence 55%, ISP") == .warning)
        #expect(severity(ip: "203.0.113.50", host: "x.example", .malicious, 90, "confidence 90%, ISP") == .critical)
        #expect(severity(ip: "203.0.113.50", host: nil, .malicious, 90, "confidence 90%, ISP") == .critical)
        #expect(severity(ip: "63.176.8.218", host: nil, .malicious, 90, "Data Center/Web Hosting/Transit") == .critical)
    }

    @Test("The audit shows each kind capped and the total with what counts")
    func cappedDisplay() {
        func alert(_ i: Int) -> SecurityAlert {
            SecurityAlert(kind: .repeatedBlock, severity: .warning, message: "m", entity: "h\(i).example", appNames: ["a"], occurredAt: now)
        }
        let alerts = (0..<20).map(alert)
        let audit = AuditEngine.evaluate(alerts: alerts, connections: [], posture: AuditPosture(status: .active, mode: .silentDeny, incomingDefault: .deny, enabledBlocklists: 3, settingsLocked: true), now: now)
        #expect(audit.findings.first { $0.id == "kind-repeatedBlock" }?.points == 15)
        let total = audit.findings.first { $0.id == "findings-total" }
        #expect(total?.detail == "plus 15.0 (counts 15.0), minus 0.0 (counts 0.0)")
        #expect(total?.rule.contains("at most 15") == true)
    }
}
