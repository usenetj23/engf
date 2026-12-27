import Testing
import Foundation
@testable import ENGFCore

@Suite("Token bucket") struct TokenBucketTests {
    @Test func burstGoesAtOnceThenTheRateHolds() {
        var bucket = TokenBucket(bytesPerSecond: 1_000, burstSeconds: 0.5)
        #expect(bucket.reserve(500, now: 0) == 0)
        #expect(abs(bucket.reserve(1_000, now: 0) - 1.0) < 1e-9)
        #expect(abs(bucket.reserve(500, now: 0) - 1.5) < 1e-9)
    }

    @Test func tokensComeBackWithTimeUpToTheBurst() {
        var bucket = TokenBucket(bytesPerSecond: 1_000, burstSeconds: 0.5)
        _ = bucket.reserve(500, now: 0)
        #expect(bucket.reserve(250, now: 0.25) == 0)
        #expect(bucket.reserve(500, now: 100) == 0)
        #expect(bucket.reserve(1, now: 100) > 0)
    }

    @Test func averageRateHoldsWhateverTheChunkSize() {
        var bucket = TokenBucket(bytesPerSecond: 10_000)
        var clock = 0.0
        var sent = 0
        while sent < 200_000 {
            clock += bucket.reserve(64 * 1024, now: clock)
            sent += 64 * 1024
        }
        #expect(clock > Double(sent - 64 * 1024) / 10_000 - 0.5)
        #expect(clock < Double(sent) / 10_000)
    }

    @Test func aClockThatGoesBackwardsGivesNothingAway() {
        var bucket = TokenBucket(bytesPerSecond: 1_000, burstSeconds: 0.5)
        _ = bucket.reserve(500, now: 10)
        #expect(bucket.reserve(500, now: 5) > 0)
    }

    @Test func changingTheRateKeepsTheBalanceWithinTheNewBurst() {
        var bucket = TokenBucket(bytesPerSecond: 1_000_000)
        bucket.setRate(100, burstSeconds: 0.25)
        #expect(bucket.burst == 25)
        #expect(bucket.reserve(25, now: 0) == 0)
        #expect(bucket.reserve(100, now: 0) > 0)
    }

    @Test func limiterSharesOneBucketAcrossFlowsOfAnApplication() {
        let limiter = SpeedLimiter()
        let limit = SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: 1_000, upBytesPerSecond: nil)
        let first = limiter.delay(app: "a", direction: .down, bytes: 250, limit: limit, now: 0)
        let second = limiter.delay(app: "a", direction: .down, bytes: 250, limit: limit, now: 0)
        #expect(first == 0 && second > 0)
        #expect(limiter.delay(app: "b", direction: .down, bytes: 250, limit: limit, now: 0) == 0)
        #expect(limiter.delay(app: "a", direction: .up, bytes: 1_000_000, limit: limit, now: 0) == 0)
    }

    @Test func limiterPicksUpAChangedRate() {
        let limiter = SpeedLimiter()
        let slow = SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: 100)
        _ = limiter.delay(app: "a", direction: .down, bytes: 1_000, limit: slow, now: 0)
        let fast = SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: 1_000_000)
        #expect(limiter.delay(app: "a", direction: .down, bytes: 100, limit: fast, now: 20) == 0)
    }

    @Test func speedLimitDropsNonsenseFromThePeer() throws {
        let json = ##"{"app":{"name":"a","letter":"A","tileHex":"#000000","identifyBy":"signature"},"downBytesPerSecond":-5,"upBytesPerSecond":9223372036854775807}"##
        let limit = try JSONDecoder().decode(SpeedLimit.self, from: Data(json.utf8))
        #expect(limit.downBytesPerSecond == nil)
        #expect(limit.upBytesPerSecond == SpeedLimit.maxRate)
        #expect(SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: 0).isActive == false)
    }
}

@Suite("Datagram allowance") struct DatagramAllowanceTests {
    @Test func holdsAQuarterOfASecondAndDropsTheRest() {
        var queue = DatagramAllowance(bytesPerSecond: 400_000)
        var kept = 0
        for _ in 0..<200 where queue.admit(1_000) { kept += 1 }
        #expect(kept == 100)
        queue.release(1_000)
        let next = queue.admit(1_000), beyond = queue.admit(1_000)
        #expect(next && !beyond)
    }

    @Test func aSlowLimitStillTakesAFewPacketsAndAFastOneIsBounded() {
        var slow = DatagramAllowance(bytesPerSecond: 1_000)
        let packets = (0..<10).filter { _ in slow.admit(1_350) }.count
        #expect(packets == 10)
        var fast = DatagramAllowance(bytesPerSecond: SpeedLimit.maxRate)
        let taken = (0..<2_000).filter { _ in fast.admit(1_350) }.count
        #expect(taken == DatagramAllowance.maximum / 1_350)
    }

    @Test func anEmptyQueueTakesADatagramOfAnySize() {
        var queue = DatagramAllowance(bytesPerSecond: 1)
        let large = queue.admit(65_507), beyond = queue.admit(1)
        queue.release(65_507)
        let after = queue.admit(1)
        #expect(large && !beyond && after)
    }

    @Test func releasingMoreThanIsQueuedLeavesItEmpty() {
        var queue = DatagramAllowance(bytesPerSecond: 1_000)
        queue.release(5_000)
        #expect(queue.queued == 0)
    }

    private func mixed(tcp: Int, rate: Int, seconds: Double) -> (tcp: Int, datagrams: Int, longest: TimeInterval) {
        let limiter = SpeedLimiter()
        let limit = SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: rate)
        var free = [Double](repeating: 0, count: tcp), sums = (tcp: 0, datagrams: 0, longest: 0.0)
        var now = 0.0
        let start = 60.0, end = start + seconds
        while now < end {
            for index in free.indices where free[index] <= now {
                free[index] = now + limiter.delay(app: "a", direction: .down, bytes: rate / 4, limit: limit, now: now)
                if free[index] >= start, free[index] < end { sums.tcp += rate / 4 }
            }
            if let wait = limiter.datagramDelay(app: "a", direction: .down, bytes: rate / 500, limit: limit, now: now) {
                sums.longest = max(sums.longest, wait)
                if now + wait >= start, now + wait < end { sums.datagrams += rate / 500 }
            }
            now += 0.001
        }
        return sums
    }

    @Test(arguments: [0, 1, 6, 20]) func datagramsNextToTcpKeepAShareAndAShortDelayUnderOneLimit(tcp: Int) {
        let rate = 100_000, sums = mixed(tcp: tcp, rate: rate, seconds: 60)
        #expect(sums.longest < 0.6)
        #expect(sums.datagrams >= rate * 60 * 4 / 10)
        #expect(tcp == 0 || sums.tcp >= rate * 60 * 3 / 10)
        #expect(Double(sums.tcp + sums.datagrams) <= Double(rate) * 60 * 1.02)
        #expect(sums.tcp + sums.datagrams >= rate * 60 * 9 / 10)
    }

    @Test func datagramsWithoutALimitInTheirDirectionDoNotWait() {
        let limit = SpeedLimit(app: AppRef(name: "a"), downBytesPerSecond: 10)
        #expect(SpeedLimiter().datagramDelay(app: "a", direction: .up, bytes: 9_000, limit: limit, now: 0) == 0)
    }

    @Test func otherUdpIsOffForLimitsSavedBeforeItExisted() throws {
        let app = ##"{"name":"a","letter":"A","tileHex":"#000000","identifyBy":"signature"}"##
        let old = try JSONDecoder().decode(SpeedLimit.self, from: Data(##"{"app":\##(app),"upBytesPerSecond":5}"##.utf8))
        #expect(!old.includesOtherUDP)
        let saved = try JSONDecoder().decode(AppLimit.self, from: Data(##"{"appID":"a","app":\##(app),"upBytesPerSecond":5}"##.utf8))
        #expect(!saved.limitsOtherUDP)
        var chosen = saved
        chosen.limitsOtherUDP = true
        let read = try JSONDecoder().decode(AppLimit.self, from: JSONEncoder().encode(chosen))
        #expect(read.speed.includesOtherUDP)
    }
}

@Suite("Daily data limits") struct DataLimitTests {
    private let slack = Fx.slack
    private func calendar(_ zone: String = "Europe/Warsaw") -> Calendar {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: zone)!
        return calendar
    }
    private func date(_ iso: String, _ calendar: Calendar) -> Date {
        let f = ISO8601DateFormatter()
        f.timeZone = calendar.timeZone
        f.formatOptions = [.withInternetDateTime]
        return f.date(from: iso)!
    }
    private func limit(_ bytes: UInt64?, lifted: Int? = nil, app: AppIdentity = Fx.slack) -> AppLimit {
        AppLimit(appID: app.id, app: app.ref(), dailyBytes: bytes, liftedDay: lifted)
    }

    @Test func countsSentPlusReceivedSinceLocalMidnightOnly() {
        let cal = calendar()
        var ledger = TrafficLedger()
        let late = date("2026-03-10T23:50:00+01:00", cal)
        let early = date("2026-03-11T00:10:00+01:00", cal)
        ledger.record(app: slack, at: late, bytesIn: 700, bytesOut: 300, calendar: cal)
        ledger.record(app: slack, at: early, bytesIn: 40, bytesOut: 10, calendar: cal)
        #expect(DataLimits.used(appID: slack.id, in: ledger, now: early.addingTimeInterval(3600), calendar: cal) == 50)
        #expect(DataLimits.used(appID: slack.id, in: ledger, now: late, calendar: cal) == 1_000)
        #expect(DataLimits.used(appID: "other", in: ledger, now: late, calendar: cal) == 0)
    }

    @Test func aNewDayStartsFromZeroAndEndsTheBlock() {
        let cal = calendar()
        var ledger = TrafficLedger()
        let evening = date("2026-03-10T22:00:00+01:00", cal)
        ledger.record(app: slack, at: evening, bytesIn: 2_000, calendar: cal)
        #expect(DataLimits.overLimit([limit(1_000)], ledger: ledger, now: evening, calendar: cal).map(\.name) == ["Slack"])
        let morning = date("2026-03-11T00:00:01+01:00", cal)
        #expect(DataLimits.overLimit([limit(1_000)], ledger: ledger, now: morning, calendar: cal).isEmpty)
    }

    @Test func midnightFollowsTheLocalDayAcrossDaylightSaving() {
        let cal = calendar()
        let before = date("2026-03-28T12:00:00+01:00", cal)
        let next = DataLimits.nextMidnight(after: before, calendar: cal)
        #expect(next == date("2026-03-29T00:00:00+01:00", cal))
        #expect(DataLimits.nextMidnight(after: next, calendar: cal).timeIntervalSince(next) == 23 * 3600)
    }

    @Test func levelsFollowTheWarningThreshold() {
        let cal = calendar()
        let now = date("2026-03-10T12:00:00+01:00", cal)
        func level(_ used: UInt64, percent: Int = 80) -> DataLimitLevel? {
            var ledger = TrafficLedger()
            ledger.record(app: slack, at: now, bytesIn: used, calendar: cal)
            return DataLimits.statuses([limit(1_000)], ledger: ledger, warningPercent: percent, now: now, calendar: cal).first?.level
        }
        #expect(level(799) == .ok)
        #expect(level(800) == .warning)
        #expect(level(999) == .warning)
        #expect(level(1_000) == .reached)
        #expect(level(5_000) == .reached)
        #expect(level(500, percent: 50) == .warning)
        #expect(level(10, percent: 0) == .ok)
        #expect(DataLimits.clampedPercent(200) == 95 && DataLimits.clampedPercent(-3) == 50)
    }

    @Test func liftingHoldsForTodayOnly() {
        let cal = calendar()
        let today = date("2026-03-10T12:00:00+01:00", cal)
        var ledger = TrafficLedger()
        ledger.record(app: slack, at: today, bytesIn: 5_000, calendar: cal)
        let lifted = limit(1_000, lifted: DataLimits.dayStart(today, calendar: cal))
        #expect(DataLimits.overLimit([lifted], ledger: ledger, now: today, calendar: cal).isEmpty)
        #expect(DataLimits.statuses([lifted], ledger: ledger, now: today, calendar: cal).first?.level == .lifted)
        let stale = limit(1_000, lifted: DataLimits.dayStart(today, calendar: cal) - 86_400)
        #expect(DataLimits.overLimit([stale], ledger: ledger, now: today, calendar: cal).count == 1)
    }

    @Test func onlyApplicationsWithADailyLimitCount() {
        let cal = calendar()
        let now = date("2026-03-10T12:00:00+01:00", cal)
        var ledger = TrafficLedger()
        ledger.record(app: slack, at: now, bytesIn: 9_000, calendar: cal)
        ledger.record(app: Fx.safari, at: now, bytesIn: 9_000, calendar: cal)
        let speedOnly = AppLimit(appID: Fx.safari.id, app: Fx.safari.ref(), downBytesPerSecond: 1_000)
        let over = DataLimits.overLimit([limit(1_000), speedOnly, limit(0, app: Fx.node)], ledger: ledger, now: now, calendar: cal)
        #expect(over.map(\.name) == ["Slack"])
        #expect(speedOnly.hasDailyLimit == false && speedOnly.isEmpty == false && AppLimit(appID: "x", app: AppRef(name: "x")).isEmpty)
    }

    @Test func limitsSurviveSettingsEncodingAndOldSettingsHaveNone() throws {
        var settings = AppSettings()
        settings.appLimits = [limit(2_000_000_000, lifted: 5)]
        settings.dataLimitWarningPercent = 70
        let read = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(settings))
        #expect(read.appLimits == settings.appLimits && read.dataLimitWarningPercent == 70)
        let old = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(AppSettings()))
        #expect(old.appLimits.isEmpty && old.dataLimitWarningPercent == DataLimits.defaultWarningPercent)
        var wild = settings
        wild.dataLimitWarningPercent = 500
        let cut = try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(wild))
        #expect(cut.dataLimitWarningPercent == 95)
    }
}
