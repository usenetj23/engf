import Foundation
import Testing
@testable import ENGFCore

@Suite("DNS over HTTPS by apps")
struct AppDoHTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)
    let own = "com.example.engf"

    private func https(_ app: String, host: String?, ip: String, port: UInt16 = 443, bundleID: String? = nil,
                       signing: CodeSigning = CodeSigning(kind: .unsigned)) -> Connection {
        let own = bundleID?.hasPrefix(self.own) == true
        var identity = AppIdentity(name: app, path: "/tmp/\(app)", signing: own ? OwnSignature.fixtureSigning : signing)
        identity.bundleID = bundleID
        return Connection(app: identity, endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp),
                          bytesSent: 500, bytesReceived: 900, connectionCount: 1, firstSeen: now, lastSeen: now,
                          verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private func findings(_ connections: [Connection], updated: [String] = [], isDNSProtected: Bool = false) -> [SecurityAlert] {
        var watch = ProgramWatch()
        watch.ownBundleID = own
        watch.moreDoH = updated.isEmpty ? nil : DomainList(updated)
        watch.isDNSProtected = isDNSProtected
        return watch.findings(in: connections, now: now).encryptedDNS
    }

    @Test func aProgramUsingAPublicDoHServiceIsOneWarningPerService() throws {
        let found = findings([
            https("dropper", host: "dns.google", ip: "8.8.8.8"),
            https("python3", host: "dns.google", ip: "8.8.4.4"),
            https("dropper", host: "mozilla.cloudflare-dns.com", ip: "104.16.248.249"),
        ]).sorted { $0.entity < $1.entity }
        #expect(found.map(\.entity) == ["dns.google", "mozilla.cloudflare-dns.com"])
        let google = try #require(found.last)
        #expect(google.kind == .appDoH && google.severity == .warning)
        #expect(found.first { $0.entity == "dns.google" }?.appNames == ["dropper", "python3"])
    }

    @Test func aDoHAddressWithoutANameCountsToo() {
        #expect(findings([https("curl", host: nil, ip: "1.1.1.1")]).map(\.entity) == ["1.1.1.1"])
        #expect(findings([https("curl", host: nil, ip: "2606:4700:4700::1111")]).count == 1)
    }

    @Test func browsersEngfOtherPortsAndOtherHostsAreNot() {
        let found = findings([
            https("Google Chrome", host: "dns.google", ip: "8.8.8.8", bundleID: "com.google.Chrome",
                  signing: .developer("Google LLC", team: "EQHXZ8M8AV")),
            https("Safari", host: "dns.google", ip: "8.8.8.8", bundleID: "com.apple.Safari", signing: .apple),
            https("eNGF Filter", host: "dns.quad9.net", ip: "9.9.9.9", bundleID: own + ".filter"),
            https("Mail", host: "www.google.com", ip: "142.250.1.1"),
            https("dig", host: "dns.google", ip: "8.8.8.8", port: 53),
        ])
        #expect(found.isEmpty)
    }

    @Test func aBrowserOnlyByNameOrBundleIDIsNotExempt() {
        let found = findings([
            https("Google Chrome", host: "dns.google", ip: "8.8.8.8", bundleID: "com.google.Chrome"),
            https("Chrome Helper", host: "dns.google", ip: "8.8.8.8"),
            https("Google Chrome", host: "dns.google", ip: "8.8.8.8", bundleID: "com.google.Chrome",
                  signing: .developer("Someone", team: "ABCDE12345")),
            https("Safari", host: "dns.google", ip: "8.8.8.8", bundleID: "com.apple.Safari", signing: .adHoc),
        ])
        #expect(found.first?.appNames == ["Chrome Helper", "Google Chrome", "Safari"])
    }

    private let chrome = (name: "Google Chrome", bundleID: "com.google.Chrome",
                          signing: CodeSigning.developer("Google LLC", team: "EQHXZ8M8AV"))

    private func protected(_ connections: [Connection], on: Bool = true) -> [SecurityAlert] {
        findings(connections, isDNSProtected: on)
    }

    @Test func aBrowserWithItsOwnDoHIsInfoWhileDNSProtectionIsOn() throws {
        let byName = try #require(protected([https(chrome.name, host: "dns.google", ip: "8.8.8.8",
                                                   bundleID: chrome.bundleID, signing: chrome.signing)]).first)
        #expect(byName.kind == .appDoH && byName.severity == .info && byName.entity == "browser:dns.google")
        #expect(byName.blockableHost == nil, "the browser's own setting is the remedy, not a block")
        #expect(byName.appNames == ["Google Chrome"] && byName.message.contains("DNS Protection"))
        let byAddress = protected([https("Safari", host: nil, ip: "1.1.1.1", bundleID: "com.apple.Safari", signing: .apple)])
        #expect(byAddress.map(\.entity) == ["browser:1.1.1.1"] && byAddress.first?.severity == .info)
    }

    @Test func aBrowserWithItsOwnDoHIsNothingWhileDNSProtectionIsOff() {
        let found = protected([https(chrome.name, host: "dns.google", ip: "8.8.8.8", bundleID: chrome.bundleID, signing: chrome.signing),
                               https("Safari", host: nil, ip: "1.1.1.1", bundleID: "com.apple.Safari", signing: .apple)], on: false)
        #expect(found.isEmpty)
    }

    @Test func eNGFsOwnDoHIsNothingWhileDNSProtectionIsOn() {
        #expect(protected([https("eNGF Filter", host: "dns.google", ip: "8.8.8.8", bundleID: own + ".filter"),
                           https("eNGF Filter", host: nil, ip: "1.1.1.1", bundleID: own + ".filter")]).isEmpty)
    }

    @Test func aProgramAtTheSameServiceKeepsTheWarning() throws {
        let found = protected([https(chrome.name, host: "dns.google", ip: "8.8.8.8", bundleID: chrome.bundleID, signing: chrome.signing),
                               https("dropper", host: "dns.google", ip: "8.8.8.8")])
        let warning = try #require(found.first { $0.severity == .warning })
        let info = try #require(found.first { $0.severity == .info })
        #expect(found.count == 2 && warning.appNames == ["dropper"] && info.appNames == ["Google Chrome"])
        #expect(warning.id != info.id && warning.entity == "dns.google" && warning.blockableHost == "dns.google")
        var feedback = AlertFeedbackLedger()
        for _ in 0..<AlertFeedbackLedger.suppressAfter { feedback.mark(info, at: Date()) }
        #expect(feedback.isSuppressed(kind: info.kind, entity: info.entity))
        #expect(!feedback.isSuppressed(kind: warning.kind, entity: warning.entity))
        let ignoredHosts: Set<String> = [info.entity]
        #expect(!ignoredHosts.contains(warning.entity))
    }

    @Test func theDownloadedListAddsServicesWithTheirSubdomains() {
        let connection = https("dropper", host: "doh.example-resolver.net", ip: "203.0.113.8")
        #expect(findings([connection]).isEmpty)
        let found = findings([connection], updated: ["example-resolver.net"])
        #expect(found.map(\.entity) == ["doh.example-resolver.net"])
        #expect(findings([https("x", host: "resolver.net", ip: "203.0.113.9")], updated: ["example-resolver.net"]).isEmpty)
    }

    @Test func onlyNamesOfTheDownloadedListAreKept() throws {
        let parsed = BlocklistParser.parse("# Title: test\ndns.example\n203.0.113.1\n198.51.100.0/24\n")
        #expect(AppDoH.domains(from: parsed) == ["dns.example"])
    }

    @Test func theListIsDueAtItsOwnIntervalAndWithinTheHourAfterAFailure() {
        #expect(DoHList.isDue(nil, now: now))
        let fresh = DoHList(domains: ["a.example"], updatedAt: now, checkedAt: now, refreshInterval: 8 * 3600)
        #expect(!DoHList.isDue(fresh, now: now.addingTimeInterval(7 * 3600)))
        #expect(DoHList.isDue(fresh, now: now.addingTimeInterval(8 * 3600)))
        var failed = fresh
        failed.lastError = "offline"
        #expect(!DoHList.isDue(failed, now: now.addingTimeInterval(BlocklistDownload.retryInterval - 1)))
        #expect(DoHList.isDue(failed, now: now.addingTimeInterval(BlocklistDownload.retryInterval)))
    }
}
