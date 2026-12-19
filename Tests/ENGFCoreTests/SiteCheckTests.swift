import Foundation
import Testing
@testable import ENGFCore

@Suite("Site check") struct SiteCheckTests {
    private static let certificate = "MIIBlzCCATygAwIBAgIUMGhlp6qO5vdwjmOk39GHC3vTF3QwCgYIKoZIzj0EAwIwMTEZMBcGA1UEAwwQc2l0ZS5leGFtcGxlLm9yZzEUMBIGA1UECgwLRXhhbXBsZSBPcmcwHhcNMjYxMjEzMTYzMTQyWhcNMzYxMjEwMTYzMTQyWjAxMRkwFwYDVQQDDBBzaXRlLmV4YW1wbGUub3JnMRQwEgYDVQQKDAtFeGFtcGxlIE9yZzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABNwVjbQ388hgE224qtgX5AJ7IzOc0q3rTQTZRxpahe3XanbqwXU1ZM8PsVGgHNhedHsNKQzeGIEpoLYxa8m52LqjMjAwMB0GA1UdDgQWBBR/AqHGZrj3J46wQYeCRNve6AdBZDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQCfc3Jl4rU1qVPLHmCkpPJoyMthaLK31xUmNYP2VjAQaQIhANV12xy99PzsWW7C6gaq2pXnyWgqTtzzV/Vy9eLHvEuk"

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    @Test func parsesCertificateFacts() throws {
        let parsed = try #require(SiteCertificate(der: Data(base64Encoded: Self.certificate)!))
        #expect(parsed.subject == "site.example.org")
        #expect(parsed.issuer == "site.example.org")
        let end = try #require(parsed.notAfter)
        #expect(Calendar(identifier: .gregorian).dateComponents(in: TimeZone(identifier: "UTC")!, from: end).year == 2036)
        #expect(try #require(parsed.notBefore) < end)
    }

    @Test func refusesBytesThatAreNotACertificate() {
        #expect(SiteCertificate(der: Data([0x30, 0x03, 0x01, 0x02])) == nil)
        #expect(SiteCertificate(der: Data()) == nil)
        #expect(SiteCertificate(der: Data(base64Encoded: Self.certificate)!.prefix(60)) == nil)
    }

    private func line(_ app: String, _ action: RuleAction, _ source: Verdict.Source = .modeDefault(.alert), _ reason: String = "default") -> SiteVerdictLine {
        SiteVerdictLine(app: app, action: action, source: source, reason: reason)
    }

    @Test func rulesStepNamesLockdownAndKillSwitch() {
        let lockdown = SiteCheck.rulesStep([line("Safari", .deny, .lockdown), line("Mail", .allow)])
        #expect(lockdown.outcome == .failed)
        #expect(lockdown.detail.contains("Safari") && lockdown.detail.contains("Lockdown"))
        let kill = SiteCheck.rulesStep([line("Safari", .deny, .vpnKillSwitch)])
        #expect(kill.detail.contains("kill switch"))
        #expect(SiteCheck.rulesStep([line("Safari", .ask)]).outcome == .warning)
        #expect(SiteCheck.rulesStep([line("Safari", .allow)]).outcome == .passed)
        #expect(SiteCheck.rulesStep([]).outcome == .skipped)
    }

    @Test func dnsProtectionRefusalFails() {
        #expect(SiteCheck.dnsProtectionStep(.blocked(matched: "ads.example")).outcome == .failed)
        #expect(SiteCheck.dnsProtectionStep(.off).outcome == .skipped)
    }

    @Test func listBlockedAnswerIsAFailureAndNamedAsBlocked() {
        let steps = SiteCheck.dnsSteps(system: .answered(["93.184.216.34"], milliseconds: 20),
                                       encrypted: .answered(["0.0.0.0"], milliseconds: 30), sinkhole: nil)
        #expect(steps[0].outcome == .passed)
        #expect(steps[1].outcome == .failed)
        #expect(steps[1].detail.contains("encrypted resolver does not resolve it"))
        let sink = SiteCheck.dnsSteps(system: .answered(["10.0.0.9"], milliseconds: 5), encrypted: nil, sinkhole: "10.0.0.9")
        #expect(sink[0].outcome == .failed)
        #expect(sink[1].outcome == .skipped)
    }

    @Test func differentAddressesAreNotAFailure() {
        let steps = SiteCheck.dnsSteps(system: .answered(["1.1.1.1"], milliseconds: 5), encrypted: .answered(["2.2.2.2"], milliseconds: 6), sinkhole: nil)
        #expect(steps[1].outcome == .passed)
        #expect(steps[1].detail.contains("other addresses"))
    }

    @Test func tlsStepJudgesExpiryNameAndTrust() {
        let good = SiteHandshake(protocolVersion: "TLS 1.3", subject: "a", issuer: "b", notBefore: now - 86_400, notAfter: now + 90 * 86_400, isTrusted: true, milliseconds: 40)
        #expect(SiteCheck.tlsStep(good, now: now).outcome == .passed)
        var expired = good; expired.notAfter = now - 1
        #expect(SiteCheck.tlsStep(expired, now: now).detail.hasPrefix("The certificate has expired"))
        var soon = good; soon.notAfter = now + 3 * 86_400
        #expect(SiteCheck.tlsStep(soon, now: now).outcome == .warning)
        var wrongName = good; wrongName.isTrusted = false; wrongName.nameMatches = false
        #expect(SiteCheck.tlsStep(wrongName, now: now).detail.hasPrefix("The certificate is for another name"))
        var untrusted = good; untrusted.isTrusted = false; untrusted.trustError = "root not trusted"
        #expect(SiteCheck.tlsStep(untrusted, now: now).detail.contains("root not trusted"))
        var old = good; old.protocolVersion = "TLS 1.0"
        #expect(SiteCheck.tlsStep(old, now: now).outcome == .warning)
        #expect(SiteCheck.tlsStep(SiteHandshake(error: "reset"), now: now).outcome == .failed)
    }

    @Test func port80ClosedIsOnlyANoteWhen443Works() {
        let refused = SiteConnect.failed("refused", milliseconds: 3)
        #expect(SiteCheck.connectStep(.tcp80, refused, otherPortWorks: true).outcome == .warning)
        #expect(SiteCheck.connectStep(.tcp80, refused, otherPortWorks: false).outcome == .failed)
        #expect(SiteCheck.connectStep(.tcp443, refused, otherPortWorks: true).outcome == .failed)
    }

    @Test func conclusionNamesTheFirstFailingStepInOrder() {
        let steps = [SiteCheckStep(.tls, .failed, "expired"), SiteCheckStep(.rules, .passed, "ok"),
                     SiteCheckStep(.tcp443, .failed, "refused"), SiteCheckStep(.systemDNS, .passed, "1.1.1.1")]
        #expect(SiteCheck.conclusion(steps) == "First problem: TCP 443. refused")
        #expect(SiteCheck.conclusion([SiteCheckStep(.rules, .failed, "Blocked for Safari")]).hasPrefix("First problem: eNGF rules"))
        #expect(SiteCheck.conclusion([SiteCheckStep(.tls, .warning, "soon")]).hasPrefix("Nothing failed"))
        #expect(SiteCheck.conclusion([SiteCheckStep(.rules, .passed, "ok")]).hasPrefix("Every step"))
        #expect(SiteCheck.conclusion([SiteCheckStep(.rules, .skipped, "none")]) == "Nothing could be tested.")
    }

    private struct FakeProbes: SiteProbes {
        var system: SiteLookup
        var encrypted: SiteLookup = .answered(["9.9.9.9"], milliseconds: 1)
        var tcp443: SiteConnect
        var tcp80: SiteConnect = .connected(milliseconds: 2, interface: "en0")
        var tls = SiteHandshake(protocolVersion: "TLS 1.3", subject: "x", issuer: "y", isTrusted: true)
        func systemLookup(_ host: String) async -> SiteLookup { system }
        var waits = Waits()
        func encryptedLookup(_ host: String, via upstream: DNSUpstream, waitingForAlert: Bool) async -> SiteLookup {
            waits.add("dns", waitingForAlert); return encrypted
        }
        func connect(to address: String, port: UInt16, waitingForAlert: Bool) async -> SiteConnect {
            waits.add("tcp\(port)", waitingForAlert); return port == 443 ? tcp443 : tcp80
        }
        func handshake(to address: String, serverName: String, waitingForAlert: Bool) async -> SiteHandshake {
            waits.add("tls", waitingForAlert); return tls
        }
    }

    private final class Waits: @unchecked Sendable {
        private let lock = NSLock(); private var seen: [String: Bool] = [:]
        func add(_ probe: String, _ waiting: Bool) { lock.withLock { seen[probe] = waiting } }
        var probes: [String: Bool] { lock.withLock { seen } }
    }

    @Test func ownProbeHeldForAnAlertWaitsForTheAnswer() async {
        let probes = FakeProbes(system: .answered(["93.184.216.34"], milliseconds: 9), tcp443: .connected(milliseconds: 12, interface: "en0"))
        let report = await SiteCheck.run(host: "www.google.com", rules: [], policy: .off,
                                         upstream: DNSUpstream.parse("https://dns.example/dns-query"), sinkhole: nil, probes: probes,
                                         ownVerdict: { _, _, _ in line("eNGF", .ask) })
        #expect(probes.waits.probes == ["dns": true, "tcp443": true, "tcp80": true, "tls": true])
        #expect(report.steps.first { $0.kind == .tcp443 }?.outcome == .passed)
    }

    @Test func ownProbeHeldAndNotAllowedSaysSo() async {
        let probes = FakeProbes(system: .answered(["93.184.216.34"], milliseconds: 9), tcp443: .failed("No answer in 125 seconds", milliseconds: 125_000),
                                tcp80: .failed("Connection refused", milliseconds: 3))
        let report = await SiteCheck.run(host: "www.google.com", rules: [], policy: .off, upstream: nil, sinkhole: nil, probes: probes,
                                         ownVerdict: { _, _, port in port == 443 ? line("eNGF", .ask) : nil })
        let tcp443 = report.steps.first { $0.kind == .tcp443 }
        #expect(tcp443?.outcome == .failed)
        #expect(tcp443?.detail.hasPrefix("eNGF asked about its own test connection") == true)
        #expect(report.steps.first { $0.kind == .tcp80 }?.detail == "Connection refused")
        #expect(probes.waits.probes == ["tcp443": true, "tcp80": false])
    }

    @Test func ownProbeBlockedIsNotTriedAndNamesTheCause() async {
        let probes = FakeProbes(system: .answered(["93.184.216.34"], milliseconds: 9), tcp443: .connected(milliseconds: 12, interface: "en0"))
        let report = await SiteCheck.run(host: "www.google.com", rules: [], policy: .off,
                                         upstream: DNSUpstream.parse("https://dns.example/dns-query"), sinkhole: nil, probes: probes,
                                         ownVerdict: { _, _, _ in line("eNGF", .deny, .lockdown) })
        #expect(probes.waits.probes.isEmpty)
        for kind in [SiteCheckStep.Kind.encryptedDNS, .tcp443, .tcp80] {
            let step = report.steps.first { $0.kind == kind }
            #expect(step?.outcome == .warning)
            #expect(step?.detail == "Not tried: eNGF's rules block eNGF's own test connection (Lockdown is on)")
        }
        #expect(report.steps.first { $0.kind == .tls }?.outcome == .skipped)
        #expect(report.conclusion.hasPrefix("Nothing failed. Worth a look: Encrypted DNS. Not tried"))
    }

    @Test func ownVerdictIsAskedForTheTypedNameAndTheResolver() async {
        let asked = Asked()
        let probes = FakeProbes(system: .answered(["93.184.216.34"], milliseconds: 9), tcp443: .connected(milliseconds: 12, interface: "en0"))
        _ = await SiteCheck.run(host: "www.google.com", rules: [], policy: .off, upstream: DNSUpstream.parse("https://dns.example:8443/dns-query"),
                                sinkhole: nil, probes: probes, ownVerdict: { host, address, port in asked.add("\(host ?? "-") \(address ?? "-") \(port)"); return nil })
        #expect(asked.all == ["dns.example - 8443", "www.google.com 93.184.216.34 443", "www.google.com 93.184.216.34 80"])
    }

    @Test func ownDownloadErrorNamesTheRule() {
        #expect(SiteOwnProbe.free.explaining("timed out", server: "lists.example") == "timed out")
        #expect(SiteOwnProbe(line("eNGF", .ask)).explaining("timed out", server: "lists.example").hasPrefix("eNGF's rules ask before eNGF itself connects to lists.example"))
        #expect(SiteOwnProbe(line("eNGF", .deny, .lockdown)).explaining("x", server: "lists.example")
                == "eNGF's rules block eNGF itself from connecting to lists.example (Lockdown is on).\nx")
        #expect(SiteOwnProbe(nil) == .free)
        #expect(SiteOwnProbe(line("eNGF", .allow)) == .free)
    }

    private final class Asked: @unchecked Sendable {
        private let lock = NSLock(); private var seen: [String] = []
        func add(_ text: String) { lock.withLock { seen.append(text) } }
        var all: [String] { lock.withLock { seen } }
    }

    @Test func runStopsAtNoAddressAndSkipsTheRest() async {
        let probes = FakeProbes(system: .nonexistent(milliseconds: 4), tcp443: .connected(milliseconds: 1, interface: nil))
        let report = await SiteCheck.run(host: "nope.example", rules: [], policy: .off, upstream: nil, sinkhole: nil, probes: probes)
        #expect(report.steps.count == SiteCheckStep.Kind.allCases.count)
        #expect(report.conclusion.hasPrefix("First problem: System DNS"))
        #expect(report.steps.last?.outcome == .skipped)
    }

    @Test func runReportsEachStepAndRoute() async {
        let probes = FakeProbes(system: .answered(["93.184.216.34"], milliseconds: 9), tcp443: .connected(milliseconds: 12, interface: "utun4"),
                                tls: SiteHandshake(protocolVersion: "TLS 1.3", subject: "x", issuer: "y", notAfter: Date.distantFuture, isTrusted: true))
        let seen = Seen()
        let report = await SiteCheck.run(host: "example.org", rules: [line("Safari", .allow)], policy: .forwarded,
                                         upstream: DNSUpstream.parse("https://dns.example/dns-query"), sinkhole: nil, probes: probes) { seen.add($0) }
        #expect(seen.count == report.steps.count)
        #expect(report.steps.first { $0.kind == .route }?.detail.contains("VPN") == true)
        #expect(report.conclusion.hasPrefix("Every step"))
    }

    @Test func aLiteralAddressNeedsNoLookup() async {
        let probes = FakeProbes(system: .failed("never asked", milliseconds: nil), tcp443: .failed("Timed out", milliseconds: 5000))
        let report = await SiteCheck.run(host: "203.0.113.5", rules: [], policy: .off, upstream: nil, sinkhole: nil, probes: probes)
        #expect(report.steps.first { $0.kind == .systemDNS }?.outcome == .skipped)
        #expect(report.conclusion.hasPrefix("First problem: TCP 443"))
    }

    private final class Seen: @unchecked Sendable {
        private let lock = NSLock(); private var n = 0
        func add(_ step: SiteCheckStep) { lock.lock(); n += 1; lock.unlock() }
        var count: Int { lock.lock(); defer { lock.unlock() }; return n }
    }
}

@Suite("Site check on the network", .enabled(if: ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1"))
struct SiteCheckNetworkTests {
    @Test func realHostPassesEveryStep() async {
        let report = await SiteCheck.run(host: "example.com", rules: [], policy: .off, upstream: nil, sinkhole: nil, probes: NetworkSiteProbes())
        #expect(report.steps.first { $0.kind == .tls }?.outcome == .passed, "\(report.steps)")
        #expect(report.steps.first { $0.kind == .tcp443 }?.outcome == .passed)
    }
}
