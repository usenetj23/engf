import Foundation
import Testing
@testable import ENGFCore

@Suite("Report extras") struct ReportExtrasTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private let home = "/Users/alice"

    @Test func capKeepsTheNewestLinesAndSaysSo() {
        let text = (1...100).map { "line \($0)" }.joined(separator: "\n")
        let capped = ReportExtras.cap(text, bytes: 60, keepEnd: true)
        #expect(capped.utf8.count < 60 + 60)
        #expect(capped.hasPrefix("[earlier lines left out"))
        #expect(capped.hasSuffix("line 100"))
        #expect(!capped.contains("line 1\n"))
    }

    @Test func capKeepsTheStartOfACrashReport() {
        let text = (1...100).map { "frame \($0)" }.joined(separator: "\n")
        let capped = ReportExtras.cap(text, bytes: 50, keepEnd: false)
        #expect(capped.hasPrefix("frame 1\n"))
        #expect(capped.hasSuffix("[rest left out, size limit]"))
    }

    @Test func shortTextIsLeftAlone() {
        #expect(ReportExtras.cap("short", bytes: 100, keepEnd: true) == "short")
    }

    @Test func oneHugeLineIsClipped() {
        let capped = ReportExtras.cap(String(repeating: "x", count: 10_000), bytes: 100, keepEnd: false)
        #expect(capped.utf8.count < 200)
    }

    @Test func redactionRemovesHomeNamesHostsAndAddresses() {
        let raw = "opened /Users/alice/Library/x.sqlite for alice on Alices-Mac to 203.0.113.9 and mail.example.org port 443 id com.apple.foo"
        let out = ReportExtras.redacted(raw, home: home, names: ["alice", "Alices-Mac"], bytes: 10_000, keepEnd: true)
        #expect(!out.contains("alice") && !out.lowercased().contains("alices"))
        #expect(out.contains("~/Library/x.sqlite"))
        #expect(!out.contains("203.0.113.9") && out.contains("<address>"))
        #expect(!out.contains("mail.example.org") && out.contains("<host>"))
        #expect(out.contains("com.apple.foo"))
    }

    @Test func logSectionIsCappedAfterRedaction() {
        let line = "2026-12-13 10:00:00.000 Df ENGFFilter[1:2] [io.github.usenetj23.engf.app.filter:filter] flow to 198.51.100.7 denied"
        let raw = "Timestamp               Ty Process[PID:TID]\n" + Array(repeating: line, count: 3_000).joined(separator: "\n")
        let section = ReportExtras.logSection(raw: raw, home: home, names: [])
        #expect(section.utf8.count <= ReportExtras.logLimitBytes + 200)
        #expect(!section.contains("198.51.100.7"))
        #expect(!section.contains("Timestamp"))
    }

    @Test func logSectionSaysWhenItCouldNotBeRead() {
        #expect(ReportExtras.logSection(raw: nil, home: home, names: []).contains("could not be read"))
        #expect(ReportExtras.logSection(raw: "\n", home: home, names: []).contains("no lines"))
    }

    @Test func logArgumentsUseTheSubsystemAndWindow() {
        let args = ReportExtras.logArguments(subsystem: "io.example.filter")
        #expect(args.contains("subsystem == \"io.example.filter\""))
        #expect(args.contains("30m"))
    }

    @Test func onlyOwnCrashReportsAreRecognised() {
        #expect(ReportExtras.isOwnCrashReport("eNGF-2026-12-12-101010.ips"))
        #expect(ReportExtras.isOwnCrashReport("io.github.usenetj23.engf.app.filter-2026.ips"))
        #expect(ReportExtras.isOwnCrashReport("ENGFFilter_2026.crash"))
        #expect(!ReportExtras.isOwnCrashReport("Safari-2026.ips"))
        #expect(!ReportExtras.isOwnCrashReport("eNGF-notes.txt"))
    }

    @Test func crashReportsAreLimitedToSevenDaysNewestFirstAndThreeFiles() {
        let day = 86_400.0
        let files = [
            ReportExtras.CrashFile(name: "eNGF-old.ips", modified: now.addingTimeInterval(-8 * day)),
            ReportExtras.CrashFile(name: "eNGF-a.ips", modified: now.addingTimeInterval(-6 * day)),
            ReportExtras.CrashFile(name: "eNGF-b.ips", modified: now.addingTimeInterval(-1 * day)),
            ReportExtras.CrashFile(name: "eNGF-c.ips", modified: now.addingTimeInterval(-2 * day)),
            ReportExtras.CrashFile(name: "eNGF-d.ips", modified: now.addingTimeInterval(-3 * day)),
            ReportExtras.CrashFile(name: "Other-x.ips", modified: now),
        ]
        let chosen = ReportExtras.selectCrashReports(files, now: now).map(\.name)
        #expect(chosen == ["eNGF-b.ips", "eNGF-c.ips", "eNGF-d.ips"])
    }

    @Test func crashSectionStripsHomeAndRespectsTheTotalCap() {
        let body = "Path: /Users/alice/Applications/eNGF.app\nCrashed on host 192.0.2.4\n" + String(repeating: "frame\n", count: 20_000)
        let section = ReportExtras.crashSection([("eNGF-1.ips", body), ("eNGF-2.ips", body), ("eNGF-3.ips", body)], home: home, names: ["alice"])
        #expect(section.utf8.count <= ReportExtras.crashTotalLimitBytes + 1_000)
        #expect(!section.contains("alice") && !section.contains("192.0.2.4"))
        #expect(section.contains("~/Applications"))
        #expect(ReportExtras.crashSection([], home: home, names: []).contains("none found"))
    }

    @Test func permissionsSectionListsEveryState() {
        let text = ReportExtras.permissionsSection([("Notifications", "allowed"), ("Login item", "off")])
        #expect(text == "Permissions and extensions:\nNotifications: allowed\nLogin item: off")
    }
}
