import Foundation
import Testing
@testable import ENGFCore

@Suite("Formatting text") struct FormattingTextTests {
    @Test func byteStepsAndDecimals() {
        #expect(Formatting.bytes(1000) == "1 KB")
        #expect(Formatting.bytes(999_999) == "1000 KB")
        #expect(Formatting.bytes(1_000_000) == "1.0 MB")
        #expect(Formatting.bytes(5_000_000_000) == "5.00 GB")
        #expect(Formatting.bytes(UInt64.max) == "18447 PB")
    }

    @Test func fractionDigitsFollowTheStep() {
        #expect(Formatting.fractionDigits(of: 5, step: 0) == 0)
        #expect(Formatting.fractionDigits(of: 5, step: 1) == 0)
        #expect(Formatting.fractionDigits(of: 5, step: 2) == 1)
        #expect(Formatting.fractionDigits(of: 150, step: 2) == 0)
        #expect(Formatting.fractionDigits(of: 5, step: 3) == 2)
        #expect(Formatting.fractionDigits(of: 50, step: 3) == 1)
        #expect(Formatting.fractionDigits(of: 500, step: 4) == 0)
    }

    @Test func rateParts() {
        #expect(Formatting.rateParts(0) == ("0", "B/s"))
        #expect(Formatting.rateParts(-5) == ("0", "B/s"))
        #expect(Formatting.rateParts(1_500).value == "2" && Formatting.rateParts(1_500).unit == "KB/s")
    }

    @Test func countGroupsThousands() {
        #expect(Formatting.count(0) == "0")
        #expect(Formatting.count(1000) == "1,000")
        #expect(Formatting.count(1_000_005) == "1,000,005")
        #expect(Formatting.count(-48_112) == "-48,112")
        #expect(Formatting.count(Int.min) == "-9,223,372,036,854,775,808")
    }

    @Test func relativeTimeBoundaries() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(-59.9), to: now) == "now")
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(-60), to: now) == "1 min")
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(-3599), to: now) == "59 min")
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(-3600), to: now) == "1 h")
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(-86_400), to: now) == "1 d")
        #expect(Formatting.relativeTime(from: now.addingTimeInterval(30), to: now, nowLabel: "just now") == "just now")
    }

    @Test func shortDate() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = try #require(TimeZone(identifier: "UTC"))
        let now = try #require(calendar.date(from: DateComponents(year: 2026, month: 12, day: 19)))
        let sameYear = try #require(calendar.date(from: DateComponents(year: 2026, month: 10, day: 2, hour: 23)))
        let earlier = try #require(calendar.date(from: DateComponents(year: 2025, month: 10, day: 12)))
        #expect(Formatting.shortDate(sameYear, now: now, calendar: calendar) == "2 Oct")
        #expect(Formatting.shortDate(earlier, now: now, calendar: calendar) == "12 Oct 2025")
        #expect(Formatting.shortDate(nil, now: now, calendar: calendar) == "Unknown")
    }

    @Test func portDisplay() {
        #expect(PortServices.display(443, transport: "TCP") == "https (443 TCP)")
        #expect(PortServices.display(8123, transport: "UDP") == "8123 UDP")
        #expect(PortServices.ports(named: "DHCP") == [67, 68])
    }
}
