import Foundation
import Testing
@testable import ENGFCore

@Suite("Unusual DNS lookups")
struct DNSLookupWatchTests {
    let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func record(_ name: String, _ type: String = "TXT", app: String? = "com.example.tool", ago: TimeInterval = 30) -> DNSQueryRecord {
        DNSQueryRecord(time: now.addingTimeInterval(-ago), name: name, type: type, application: app, result: .answered, resolver: nil, milliseconds: 5)
    }

    private func txtLookups(_ n: Int, of name: String = "example.com", app: String? = "com.example.tool", ago: TimeInterval = 30) -> [DNSQueryRecord] {
        (0..<n).map { _ in record(name, app: app, ago: ago) }
    }

    private func learned(_ watch: DNSLookupWatch, app: String? = "com.example.tool") {
        _ = watch.observe(txtLookups(1, app: app, ago: 1_230), now: now.addingTimeInterval(-1_200))
        _ = watch.observe(txtLookups(1, app: app, ago: 630), now: now.addingTimeInterval(-600))
    }

    @Test func aProgramIsNotJudgedInItsFirstWindowsHoweverOftenItIsLookedAt() {
        let watch = DNSLookupWatch()
        let start = now.addingTimeInterval(-1_200)
        for minute in 0..<19 { #expect(watch.observe(txtLookups(60, ago: 1_230 - Double(minute) * 60), now: start.addingTimeInterval(Double(minute) * 60)).isEmpty) }
        #expect(watch.observe(txtLookups(300), now: now).count == 1)
    }

    @Test func manyDistinctNamesOfAnyTypeAreAFindingButCDNNamesAreNot() throws {
        let watch = DNSLookupWatch()
        learned(watch)
        let tunnel = (0..<40).map { record("c\($0).tunnel.example", "A") }
        #expect(try #require(watch.observe(tunnel, now: now).first).domain == "tunnel.example")
        let other = DNSLookupWatch()
        learned(other)
        let video = (0..<40).map { record("rr\($0)---sn-abc.googlevideo.com", "A") }
        #expect(other.observe(video, now: now).isEmpty)
    }

    @Test func lookupsFromBeforeTheClockWasSetBackDoNotCount() {
        let watch = DNSLookupWatch()
        learned(watch)
        #expect(watch.observe(txtLookups(300, ago: -3_600), now: now).isEmpty)
    }

    @Test func aFewTXTLookupsAreNotUnusual() {
        let watch = DNSLookupWatch()
        #expect(watch.observe(txtLookups(40 - 1), now: now).isEmpty)
    }

    @Test func manyTXTLookupsFromOneProgramAreAFinding() throws {
        let watch = DNSLookupWatch()
        learned(watch)
        let found = try #require(watch.observe(txtLookups(60), now: now).first)
        #expect(found.application == "com.example.tool" && found.txtCount == 60 && found.domain == nil)
        let alert = found.alert(applicationName: "tool")
        #expect(alert.kind == .dnsLookupVolume && alert.severity == .warning && alert.entity == "app:tool")
        #expect(alert.message.contains("60 TXT lookups"))
    }

    @Test func manyDistinctNamesUnderOneDomainAreAFindingEvenWhenFewerThanTheTXTFloor() throws {
        let watch = DNSLookupWatch()
        learned(watch)
        let records = (0..<30).map { record("c\($0).data.example.org") }
        let found = try #require(watch.observe(records, now: now).first)
        #expect(found.domain == "example.org" && found.names == 30)
        #expect(found.alert(applicationName: "tool").message.contains("30 different names under example.org"))
    }

    @Test func aProgramThatAlwaysLooksUpManyTXTRecordsIsNotFlaggedForIt() {
        let calm = DNSLookupWatch()
        for _ in 0..<5 { _ = calm.observe(txtLookups(39), now: now) }
        #expect(calm.observe(txtLookups(45), now: now).isEmpty)
    }

    @Test func aBurstAfterQuietWindowsIsFlaggedAndDoesNotRaiseItsOwnBaseline() {
        let watch = DNSLookupWatch()
        learned(watch)
        for _ in 0..<3 { _ = watch.observe(txtLookups(2), now: now) }
        #expect(watch.observe(txtLookups(80), now: now).count == 1)
        #expect(watch.observe(txtLookups(80), now: now).count == 1)
    }

    @Test func otherTypesOldRecordsAndUnattributedLookupsAreIgnored() {
        let watch = DNSLookupWatch()
        let records = (0..<100).map { record("c\($0).example.org", "A") }
            + (0..<100).map { _ in record("example.com", ago: 3_600) }
            + (0..<100).map { _ in record("example.com", app: nil) }
        #expect(watch.observe(records, now: now).isEmpty)
    }

    @Test func eachProgramIsJudgedOnItsOwn() {
        let watch = DNSLookupWatch()
        let records = txtLookups(25, app: "a") + txtLookups(25, app: "b")
        #expect(watch.observe(records, now: now).isEmpty)
    }
}
