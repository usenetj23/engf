import Testing
import Foundation
@testable import ENGFCore

private let now = Date(timeIntervalSince1970: 1_800_000_000)

private func flow(host: String?, ip: String, app: String = "Safari", bundle: String? = nil, port: UInt16 = 443,
                  country: String? = "US", denied: Bool = false, count: Int = 1) -> Connection {
    var endpoint = Endpoint(host: host, ip: ip, port: port, transport: .tcp)
    if let country { endpoint.geo = GeoLocation(country: country, countryCode: country, latitude: 1, longitude: 1) }
    let identity = AppIdentity(name: app, bundleID: bundle, path: "/Applications/\(app).app",
                               signing: bundle?.hasPrefix(FilterIPC.appBundleID) ?? false ? OwnSignature.fixtureSigning : CodeSigning(kind: .unsigned))
    let verdict = denied ? Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "test")
                         : Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test")
    return Connection(app: identity, endpoint: endpoint, bytesSent: 1_000, bytesReceived: 5_000, connectionCount: count,
                      firstSeen: now.addingTimeInterval(-7_200), lastSeen: now, verdict: verdict)
}

private func verdict(_ ip: String, _ status: ThreatIntelVerdict.Status, score: Int, detail: String) -> ThreatIntelVerdict {
    ThreatIntelVerdict(ip: ip, provider: .abuseipdb, status: status, score: score, detail: detail, checkedAt: now)
}

@Suite("Threat intel calibration")
struct ThreatCalibrationTests {
    private func threat(_ c: Connection, _ v: ThreatIntelVerdict) -> SecurityAlert? {
        SecurityAlertEngine.evaluate(connections: [c], threatVerdicts: [c.endpoint.ip: v], now: now).first { $0.kind == .threatHit }
    }

    @Test("GitHub Pages on a shared address: info, not critical")
    func githubPages() {
        let c = flow(host: "formulae.brew.sh", ip: "185.199.108.153")
        let v = verdict("185.199.108.153", .malicious, score: 88, detail: "confidence 88%, 40 reports, GitHub, Inc., Content Delivery Network")
        let a = threat(c, v)
        #expect(a?.severity == .info)
        #expect(a?.message.contains("shared address") == true)
    }

    @Test("Google CDN address of a named service: info")
    func googleCDN() {
        let c = flow(host: "push.services.mozilla.com", ip: "34.107.243.93")
        #expect(threat(c, verdict("34.107.243.93", .malicious, score: 60, detail: "confidence 60%, 5 reports"))?.severity == .info)
    }

    @Test("Hosting alone is not shared: a command server on a rented server keeps its weight")
    func hosting() {
        let detail = "confidence 90%, 12 reports, Amazon.com, Inc., Data Center/Web Hosting/Transit"
        #expect(threat(flow(host: "a100row.example", ip: "63.176.8.218"), verdict("63.176.8.218", .malicious, score: 90, detail: detail))?.severity == .critical)
        #expect(threat(flow(host: nil, ip: "63.176.8.218"), verdict("63.176.8.218", .malicious, score: 90, detail: detail))?.severity == .critical)
    }

    @Test("Critical needs a malicious verdict with confidence of 75 or more on an address that is not shared")
    func criticalBar() {
        let ip = "203.0.113.50"
        let plain = "confidence 90%, 200 reports, Some ISP, Fixed Line ISP"
        #expect(threat(flow(host: "bad.example", ip: ip), verdict(ip, .malicious, score: 90, detail: plain))?.severity == .critical)
        #expect(threat(flow(host: "bad.example", ip: ip), verdict(ip, .malicious, score: 75, detail: plain))?.severity == .critical)
        #expect(threat(flow(host: "bad.example", ip: ip), verdict(ip, .malicious, score: 60, detail: plain))?.severity == .warning)
        #expect(threat(flow(host: "bad.example", ip: ip), verdict(ip, .suspicious, score: 55, detail: plain))?.severity == .warning)
        #expect(threat(flow(host: "bad.example", ip: ip), verdict(ip, .suspicious, score: 40, detail: plain))?.severity == .info)
    }

    @Test("Own tool traffic raises no finding at all")
    func ownTraffic() {
        let c = flow(host: nil, ip: "77.88.8.8", app: "eNGF", bundle: FilterIPC.appBundleID, port: 53, country: "RU")
        let alerts = SecurityAlertEngine.evaluate(connections: [c], threatVerdicts: ["77.88.8.8": verdict("77.88.8.8", .malicious, score: 99, detail: "x")], now: now)
        #expect(alerts.isEmpty)
    }

    @Test("A CDN cache host that GeoIP places in a watchlist country is info; a real one stays a warning")
    func watchlist() {
        let cache = flow(host: "rr4---sn-abc.googlevideo.com", ip: "203.0.113.7", country: "RU")
        let real = flow(host: "news.example", ip: "203.0.113.8", country: "RU")
        let alerts = SecurityAlertEngine.evaluate(connections: [cache, real], now: now)
        #expect(alerts.first { $0.kind == .watchlistHit && $0.entity == "rr4---sn-abc.googlevideo.com" }?.severity == .info)
        #expect(alerts.first { $0.kind == .watchlistHit && $0.entity == "news.example" }?.severity == .warning)
    }
}
