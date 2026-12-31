import Foundation
import Testing
@testable import ENGFCore

struct ScheduleTests {
    @Test func theHoursFollowTheMacToAnotherTimeZone() async {
        await #expect(processExitsWith: .success) {
            setenv("TZ", "Europe/Warsaw", 1)
            let noon = Date(timeIntervalSince1970: 1_767_265_200)
            guard Schedule.readTimeZone().identifier == "Europe/Warsaw", Schedule.clock(at: noon)?.minute == 12 * 60 else { exit(2) }
            setenv("TZ", "Asia/Tokyo", 1)
            guard TimeZone.autoupdatingCurrent.identifier == "Europe/Warsaw" else { exit(3) }
            guard Schedule.readTimeZone().identifier == "Asia/Tokyo", Schedule.clock(at: noon)?.minute == 20 * 60 else { exit(4) }
        }
    }

    private var calendar: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "UTC")!
        return c
    }

    private func date(day: Int, _ hour: Int, _ minute: Int = 0) -> Date {
        calendar.date(from: DateComponents(year: 2026, month: 12, day: day, hour: hour, minute: minute))!
    }

    private let workHours = Schedule(name: "workhours", weekdays: [2, 3, 4, 5, 6], windows: [.init(start: 8 * 60, end: 20 * 60)])

    @Test func opensOnItsDaysBetweenItsTimes() {
        #expect(workHours.isActive(at: date(day: 7, 8), calendar: calendar))
        #expect(workHours.isActive(at: date(day: 7, 19, 59), calendar: calendar))
        #expect(!workHours.isActive(at: date(day: 7, 20), calendar: calendar), "the end is not included")
        #expect(!workHours.isActive(at: date(day: 7, 7, 59), calendar: calendar))
        #expect(!workHours.isActive(at: date(day: 12, 10), calendar: calendar), "Saturday")
    }

    @Test func aWindowPastMidnightBelongsToTheDayItStarted() {
        let night = Schedule(name: "night", weekdays: [6], windows: [.init(start: 22 * 60, end: 6 * 60)])
        #expect(night.isActive(at: date(day: 11, 23), calendar: calendar), "Friday evening")
        #expect(night.isActive(at: date(day: 12, 5), calendar: calendar), "Saturday morning, the same night")
        #expect(!night.isActive(at: date(day: 12, 23), calendar: calendar), "Saturday evening is not a Friday start")
        #expect(!night.isActive(at: date(day: 11, 5), calendar: calendar), "Friday morning follows a Thursday night")
    }

    @Test func theClockFollowsDaylightSaving() {
        var warsaw = Calendar(identifier: .gregorian)
        warsaw.timeZone = TimeZone(identifier: "Europe/Warsaw")!
        let twoToThree = Schedule(name: "Night", weekdays: [1], windows: [.init(start: 120, end: 180)])
        func open(_ time: String) -> Bool { twoToThree.isActive(at: ISO8601DateFormatter().date(from: time)!, calendar: warsaw) }
        #expect(["2026-03-29T00:59:59Z", "2026-03-29T01:00:00Z"].map(open) == [false, false])
        #expect(["2026-10-24T23:59:59Z", "2026-10-25T00:00:00Z", "2026-10-25T01:30:00Z", "2026-10-25T02:00:00Z"].map(open) == [false, true, true, false])
        let turn = ["2026-03-28T22:59:00Z", "2026-03-28T23:00:00Z"].map { Schedule.clock(at: ISO8601DateFormatter().date(from: $0)!, calendar: warsaw) }
        #expect(turn.map { $0?.weekday } == [7, 1] && turn.map { $0?.minute } == [1_439, 0])
    }

    @Test func noDaysMeansEveryDayAndNoWindowsMeansTheWholeDay() {
        #expect(Schedule(name: "all").isActive(at: date(day: 12, 3), calendar: calendar))
        #expect(Schedule(name: "weekend", weekdays: [1, 7]).isActive(at: date(day: 12, 3), calendar: calendar))
        #expect(!Schedule(name: "weekend", weekdays: [1, 7]).isActive(at: date(day: 7, 3), calendar: calendar))
    }

    @Test func anEmptyWindowOpensNothing() {
        let broken = Schedule(name: "broken", windows: [.init(start: 600, end: 600)])
        #expect(!broken.isActive(at: date(day: 7, 10), calendar: calendar))
    }

    @Test func aProfileSavedBeforeSchedulesStillDecodes() throws {
        let profile = Profile(name: "Home")
        var json = try #require(JSONSerialization.jsonObject(with: JSONEncoder().encode(profile)) as? [String: Any])
        json.removeValue(forKey: "scheduleID")
        let back = try JSONDecoder().decode(Profile.self, from: JSONSerialization.data(withJSONObject: json))
        #expect(back.scheduleID == nil)
    }

    @Test func theSummaryNamesDaysAndTimes() {
        #expect(workHours.summary(calendar: calendar) == "Mon, Tue, Wed, Thu, Fri, 08:00 to 20:00")
        #expect(Schedule(name: "x").summary(calendar: calendar) == "Every day")
    }
}

struct HostsFileTests {
    @Test func readsAddressesAndNamesAndIgnoresComments() {
        let report = HostsFile.analyze("""
        # a comment
        127.0.0.1   localhost
        ::1  localhost ip6-localhost  # trailing
        fe80::1%lo0 localhost

        """)
        #expect(report.problems.isEmpty)
        #expect(report.lines.map(\.address) == ["127.0.0.1", "::1", "fe80::1%lo0"])
        #expect(report.lines[1].names == ["localhost", "ip6-localhost"])
        #expect(report.isWritable)
    }

    @Test func namesTheLineOfEachProblem() {
        let report = HostsFile.analyze("127.0.0.1 ok.example\n127.0.0.1 http://launcher.example/\nnot-an-ip host\n127.0.0.2\n")
        #expect(report.problems.map(\.line) == [2, 3, 4])
        #expect(report.isWritable, "a bad line is a warning, the text can still be written")
    }

    @Test func warnsWhenPublicAndLocalAddressesAreMixed() {
        #expect(HostsFile.analyze("127.0.0.1 a.example\n203.0.113.9 b.example\n").mixedPublic == ["203.0.113.9"])
        #expect(HostsFile.analyze("203.0.113.9 b.example\n").mixedPublic.isEmpty)
        #expect(HostsFile.analyze("127.0.0.1 a.example\n10.0.0.5 b.example\n").mixedPublic.isEmpty)
    }

    @Test func refusesTextThatCannotBeWritten() {
        #expect(!HostsFile.analyze("127.0.0.1 a\u{0}b\n").isWritable)
        #expect(!HostsFile.analyze(String(repeating: "127.0.0.1 a.example\n", count: 60_000)).isWritable)
    }

    @Test func readsHostSwitchProfiles() throws {
        let json = Data(#"{"profiles":[{"id":"1","name":"WoT","content":"127.0.0.1 localhost\n","enabled":false,"profile_type":"local","remote_url":null,"last_synced":null},{"id":"2","name":" ","content":"x","enabled":true,"profile_type":"local","remote_url":null,"last_synced":null}],"guard_external_changes":true}"#.utf8)
        let profiles = try HostsFile.profiles(fromHostSwitch: json)
        #expect(profiles.map(\.name) == ["WoT"])
        #expect(profiles.allSatisfy { !$0.isEnabled }, "nothing is switched on by an import")
    }
}
