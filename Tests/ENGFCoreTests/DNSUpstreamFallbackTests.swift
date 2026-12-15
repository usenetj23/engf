import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS upstream fallback") struct DNSUpstreamFallbackTests {
    private func hosts(_ setting: String) -> [String] {
        DNSProxySettings(upstream: setting).upstreams?.upstreams.compactMap(\.host) ?? []
    }

    @Test func aPublicUnfilteredServerGetsBackupsOfOtherOperatorsAfterIt() {
        #expect(hosts("https://dns.quad9.net/dns-query") == ["dns.quad9.net", "1.1.1.1", "dns.google"])
        #expect(hosts("https://dns.google/dns-query\nhttps://9.9.9.9/dns-query") == ["dns.google", "9.9.9.9", "1.1.1.1"])
    }

    @Test func noBackupComesFromTheOperatorAlreadyChosen() {
        #expect(hosts("https://cloudflare-dns.com/dns-query") == ["cloudflare-dns.com", "dns.google", "dns.quad9.net"])
        #expect(hosts("1.0.0.1:853") == ["1.0.0.1", "dns.google", "dns.quad9.net"])
        #expect(hosts("https://8.8.4.4/dns-query") == ["8.8.4.4", "1.1.1.1", "dns.quad9.net"])
    }

    @Test(arguments: [
        "https://family.cloudflare-dns.com/dns-query", "https://dns.adguard-dns.com/dns-query", "https://dns.nextdns.io/abc123",
        "https://doh.example/dns-query", "192.168.1.1", "9.9.9.9", "https://dns.quad9.net/dns-query\n192.168.1.1",
        "https://dns.quad9.net/dns-query 192.0.2.7",
    ])
    func filteringCustomPlainAndLocalServersGetNoBackup(setting: String) {
        #expect(DNSProxySettings(upstream: setting).backupUpstreams.isEmpty)
        #expect(DNSProxySettings(upstream: setting).upstreams == DNSUpstreamSet.parse(setting).set)
    }

    @Test func theUsersOwnServersComeFirstAndTheSetStaysWithinItsCeiling() {
        #expect(hosts("https://dns.google/dns-query\nhttps://8.8.4.4/dns-query\nhttps://9.9.9.9/dns-query")
            == ["dns.google", "8.8.4.4", "9.9.9.9", "1.1.1.1"])
        #expect(hosts("https://dns.google/dns-query\nhttps://8.8.4.4/dns-query\nhttps://9.9.9.9/dns-query\nhttps://149.112.112.112/dns-query")
            == ["dns.google", "8.8.4.4", "9.9.9.9", "149.112.112.112"])
    }

    @Test func noUpstreamStillMeansTheServerEachQueryWasMeantFor() {
        #expect(DNSProxySettings(upstream: "").upstreams == nil)
        #expect(DNSProxySettings(upstream: "").backupUpstreams.isEmpty)
    }

    @Test func theBackupsAreNamedForTheLog() {
        let names = DNSProxySettings(upstream: "https://dns.quad9.net/dns-query").backupUpstreams.map(\.logName)
        #expect(names == ["Cloudflare (DoH 1.1.1.1)", "Google (DoH dns.google)"])
    }

    @Test func aDeadPrimaryIsProbedLessOftenEachTimeItFailsAgain() {
        let base: TimeInterval = 60
        #expect(DNSResolver.retryWindow(base: base, failedProbes: 0) == 60)
        #expect(DNSResolver.retryWindow(base: base, failedProbes: 1) == 60)
        #expect(DNSResolver.retryWindow(base: base, failedProbes: 2) == 120)
        #expect(DNSResolver.retryWindow(base: base, failedProbes: 3) == 240)
        #expect(DNSResolver.retryWindow(base: base, failedProbes: 50) == 960)
        #expect(DNSResolver.retryWindow(base: 0, failedProbes: 9) == 0)
    }
}

@Suite("DNS upstream health") struct DNSUpstreamHealthTests {
    private let now = Date(timeIntervalSince1970: 1_000_000)
    private let primary = "DoH dns.quad9.net"
    private let backup = "Cloudflare (DoH 1.1.1.1)"

    private func record(_ result: DNSQueryRecord.Result, _ resolver: String?, ago: TimeInterval = 10) -> DNSQueryRecord {
        DNSQueryRecord(time: now.addingTimeInterval(-ago), name: "example.com", type: "A", application: nil,
                       result: result, resolver: resolver, milliseconds: 5)
    }

    private func assess(_ records: [DNSQueryRecord]) -> DNSUpstreamHealth {
        DNSUpstreamHealth.assess(records, primary: primary, backups: [backup], since: now.addingTimeInterval(-120))
    }

    @Test func answersFromTheChosenServerAreHealthy() {
        #expect(assess([record(.answered, primary), record(.cached, backup)]) == .healthy)
        #expect(assess([]) == .healthy)
    }

    @Test func anAnswerFromABackupSaysTheChosenServerDoesNotAnswer() {
        let records = [record(.answered, primary, ago: 60), record(.answered, backup, ago: 5)]
        #expect(assess(records) == .usingBackup(failing: primary, backup: backup))
    }

    @Test func theChosenServerAnsweringAgainEndsIt() {
        #expect(assess([record(.answered, backup, ago: 60), record(.answered, primary, ago: 5)]) == .healthy)
    }

    @Test func onlyFailuresMeanNoServerAnswers() {
        let failed = (0..<3).map { record(.failed, backup, ago: Double($0)) }
        #expect(assess(failed) == .noneAnswers(failing: primary))
        #expect(assess(Array(failed.prefix(2))) == .healthy, "two failures are not enough to say so")
    }

    @Test func oldRecordsAndOtherResolversDoNotCount() {
        #expect(assess([record(.answered, backup, ago: 500)]) == .healthy)
        #expect(assess((0..<5).map { _ in record(.failed, "UDP 192.0.2.53") }) == .healthy)
    }
}
