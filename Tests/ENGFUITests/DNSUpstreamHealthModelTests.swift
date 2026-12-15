import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct DNSUpstreamHealthModelTests {
    private let now = Date(timeIntervalSince1970: 2_000_000)

    private func record(_ result: DNSQueryRecord.Result, _ resolver: String) -> DNSQueryRecord {
        DNSQueryRecord(time: now.addingTimeInterval(-5), name: "example.com", type: "A", application: nil,
                       result: result, resolver: resolver, milliseconds: 5)
    }

    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.dnsUpstreamURL = "https://dns.quad9.net/dns-query" }
        m.setDNSProxyState(.active)
        return m
    }

    @Test func aBackupAnsweringIsShownAndTheChosenServerAnsweringEndsIt() throws {
        let m = try model()
        m.applyDNSUpstreamHealth([record(.answered, "Cloudflare (DoH 1.1.1.1)")], now: now)
        #expect(m.dnsUpstreamHealth == .usingBackup(failing: "DoH dns.quad9.net", backup: "Cloudflare (DoH 1.1.1.1)"))
        #expect(m.dnsEncryption == .backup)
        m.applyDNSUpstreamHealth([record(.answered, "DoH dns.quad9.net")], now: now)
        #expect(m.dnsUpstreamHealth == .healthy)
        #expect(m.dnsEncryption == .on)
    }

    @Test func noServerAnsweringIsShown() throws {
        let m = try model()
        m.applyDNSUpstreamHealth(Array(repeating: record(.failed, "Google (DoH dns.google)"), count: 3), now: now)
        #expect(m.dnsUpstreamHealth == .noneAnswers(failing: "DoH dns.quad9.net"))
        #expect(m.dnsEncryption == .failing)
    }

    @Test func aChangeOfServerForgetsWhatTheOldOneDid() throws {
        let m = try model()
        m.applyDNSUpstreamHealth([record(.answered, "Cloudflare (DoH 1.1.1.1)")], now: now)
        m.updateSettings { $0.dnsUpstreamURL = "https://dns.google/dns-query" }
        m.refreshDNSResolver()
        #expect(m.dnsUpstreamHealth == .healthy)
    }

    @Test func onlyAWorseStateIsNotifiedAndNoneAnsweringOnlyWithANetwork() {
        let backup = DNSUpstreamHealth.usingBackup(failing: "DoH dns.quad9.net", backup: "Cloudflare (DoH 1.1.1.1)")
        let none = DNSUpstreamHealth.noneAnswers(failing: "DoH dns.quad9.net")
        #expect(AppModel.notifiesDNSUpstream(from: .healthy, to: backup, online: true))
        #expect(AppModel.notifiesDNSUpstream(from: backup, to: none, online: true))
        #expect(AppModel.notifiesDNSUpstream(from: .healthy, to: none, online: true))
        #expect(!AppModel.notifiesDNSUpstream(from: none, to: backup, online: true))
        #expect(!AppModel.notifiesDNSUpstream(from: backup, to: .healthy, online: true))
        #expect(!AppModel.notifiesDNSUpstream(from: .healthy, to: none, online: false))
        #expect(!AppModel.notifiesDNSUpstream(from: backup, to: none, online: false))
        #expect(AppModel.notifiesDNSUpstream(from: .healthy, to: backup, online: false))
    }
}
