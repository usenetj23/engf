import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("DNS resolver model") struct DNSResolverModelTests {
    @Test func runningStateFollowsTheResolverNotTheSetting() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.dnsUpstreamURL = "" }
        #expect(m.settings.dnsProtectionEnabled)
        #expect(!m.dnsResolverRunning, "no valid upstream, so nothing is listening")
        #expect(m.lastError?.title == AppModel.dnsNotStartedTitle)

        m.updateSettings { $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(m.dnsResolverRunning)
        #expect(m.lastError == nil, "the DNS error is cleared once the resolver runs")

        m.updateSettings { $0.dnsProtectionEnabled = false }
        #expect(!m.dnsResolverRunning)
    }

    @Test func successfulStartKeepsUnrelatedErrors() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        let unrelated = ModelError(title: "Couldn’t save changes", message: "disk full")
        m.lastError = unrelated
        m.updateSettings { $0.dnsProtectionEnabled = true; $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(m.dnsResolverRunning)
        #expect(m.lastError == unrelated)
        m.updateSettings { $0.dnsProtectionEnabled = false }
    }
}

extension DNSResolverModelTests {
    private final class Sent: @unchecked Sendable { var values: [DNSProxySettings?] = [] }

    @Test func handsTheFilterTheSettingsAndStandsDownWhenItTakesOver() {
        let m = AppModel.preview
        m.dnsResolverPort = 0
        let sent = Sent()
        m.onDNSProxyChanged = { sent.values.append($0) }

        m.updateSettings {
            $0.dnsProtectionEnabled = true
            $0.dnsUpstreamURL = ""
            $0.dnsOverrides = ["10.0.0.5 nas.example"]
            $0.dnsSinkholeAddress = "10.0.0.9"
        }
        #expect(sent.values.last == DNSProxySettings(overrides: ["10.0.0.5 nas.example"], sinkholeAddress: "10.0.0.9"))
        #expect(m.lastError == nil, "the filter extension needs no upstream of its own")
        #expect(!m.dnsResolverRunning)

        m.setDNSProxyState(.active)
        #expect(m.dnsProxyState == .active)
        m.updateSettings { $0.dnsUpstreamURL = "192.0.2.1" }
        #expect(!m.dnsResolverRunning, "no loopback listener while the filter answers DNS")

        m.updateSettings { $0.dnsProtectionEnabled = false }
        #expect(sent.values.last == .some(nil))
    }
}

@MainActor
@Suite("Network DNS for a while") struct NetworkDNSTests {
    private func model() throws -> AppModel {
        let m = AppModel(store: try Store(location: .memory))
        m.dnsResolverPort = 0
        m.updateSettings {
            $0.dnsProtectionEnabled = true
            $0.dnsUpstreamURL = "https://dns.example/dns-query"
            $0.dnsAppResolvers = ["com.example.app 192.0.2.9"]
            $0.dnsBlockedSuffixes = ["ads.example"]
        }
        return m
    }

    @Test func lookupsGoWhereTheyWereMeantForWhileItLastsAndBlockingStays() throws {
        let m = try model()
        m.useNetworkDNS()
        let during = m.dnsProxySettingsForTesting
        #expect(during.upstream == "https://dns.example/dns-query" && during.applicationResolvers == ["com.example.app 192.0.2.9"])
        #expect(during.networkDNSUntil == m.networkDNSUntil && during.networkDNSUntil != nil)
        #expect(during.blockedSuffixes.contains("ads.example"))
        #expect(m.networkDNSUntil != nil)
        m.encryptAgain()
        let after = m.dnsProxySettingsForTesting
        #expect(after.upstream == "https://dns.example/dns-query" && after.applicationResolvers == ["com.example.app 192.0.2.9"])
        #expect(after.networkDNSUntil == nil)
        #expect(m.networkDNSUntil == nil)
    }

    @Test func itEndsOnItsOwnAfterTheTime() async throws {
        let m = try model()
        m.useNetworkDNS(for: 0.05)
        for _ in 0..<100 where m.networkDNSUntil != nil { try await Task.sleep(for: .milliseconds(100)) }
        #expect(m.networkDNSUntil == nil && m.dnsProxySettingsForTesting.networkDNSUntil == nil)
    }

    @Test func theButtonNeedsTheExtensionToAnswerDNS() throws {
        let m = try model()
        #expect(!m.canUseNetworkDNS)
    }
}
