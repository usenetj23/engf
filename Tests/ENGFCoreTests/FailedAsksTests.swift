import Testing
@testable import ENGFCore

struct FailedAsksTests {
    @Test func threeFailuresInARowEndTheAsking() {
        var asks = FailedAsks()
        asks.registered(process: 10)
        for _ in 0..<2 { asks.ended(process: 10, isAnswered: false) }
        asks.ended(process: 10, isAnswered: true)
        for _ in 0..<2 { asks.ended(process: 10, isAnswered: false) }
        #expect(asks.mayAsk)
        asks.ended(process: 10, isAnswered: false)
        #expect(!asks.mayAsk)
        asks.registered(process: 10)
        #expect(!asks.mayAsk, "the same process drops the next link too")
    }

    @Test func aReplacedFilterIsAskedAgain() {
        var asks = FailedAsks()
        asks.registered(process: 10)
        for _ in 0..<3 { asks.ended(process: 10, isAnswered: false) }
        asks.registered(process: 11)
        #expect(asks.mayAsk && asks.process == 11)
        for _ in 0..<3 { asks.ended(process: 10, isAnswered: false) }
        #expect(asks.mayAsk, "late failures of the one before")
        for _ in 0..<2 { asks.ended(process: 11, isAnswered: false) }
        asks.ended(process: 10, isAnswered: true)
        asks.ended(process: 11, isAnswered: false)
        #expect(!asks.mayAsk)
    }

    @Test func aFilterThatStartsAgainAndAgainIsNotAskedForever() {
        var asks = FailedAsks()
        for process in 1...5 as ClosedRange<Int32> {
            asks.registered(process: process)
            asks.ended(process: process, isAnswered: true)
            #expect(asks.mayAsk == (process < 5), "\(process)")
            for _ in 0..<3 where asks.mayAsk { asks.ended(process: process, isAnswered: false) }
        }
        asks.registered(process: 9)
        #expect(!asks.mayAsk)
        var other = FailedAsks()
        other.registered(process: 2)
        #expect((0..<20).allSatisfy { _ in !other.ended(process: 1, isAnswered: false) } && other.mayAsk, "of a process that is gone")
        var told = 0
        for process in 3...8 as ClosedRange<Int32> {
            other.registered(process: process)
            for _ in 0..<2 where other.ended(process: process, isAnswered: false) { told += 1 }
        }
        #expect(told == 1 && !other.mayAsk)
    }
}
