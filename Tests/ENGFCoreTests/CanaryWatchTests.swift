import Foundation
import Testing
@testable import ENGFCore

struct CanaryWatchTests {
    private let home = "/Users/ann"
    private let at = Date(timeIntervalSince1970: 1_000)

    private func config(watching: Bool = true) -> CaptureAccessConfig {
        CaptureAccessConfig(ownTeamID: "ABCDE12345", ownBundleID: "io.github.usenetj23.engf.app",
                            watchesCanaries: watching, canaryPaths: ["/Users/ann/Documents/eNGF Canary a.txt"])
    }

    private func engine(watching: Bool = true) -> CanaryEngine {
        let config = config(watching: watching)
        return CanaryEngine(config: config, places: CanaryPlaces(homes: [home], canaries: config.canaryPaths))
    }

    @Test func onlyCanariesInsideAHomeAreWatched() {
        let places = CanaryPlaces(homes: [home], canaries: ["/Users/ann/Desktop/c.txt", "/etc/hosts", "/Users/ann/../bob/x", "/Users/ann"])
        #expect(places.paths == ["/Users/ann/Desktop/c.txt"])
        #expect(places.canary(in: ["/Users/ann/Desktop/c.txt.sb", "/Users/ann/Desktop/c.txt"]) == "/Users/ann/Desktop/c.txt")
        #expect(places.canary(in: ["/etc/hosts"]) == nil)
    }

    @Test func aProgramIsReportedOncePerCanaryActionAndMinute() {
        let engine = engine(), canary = "/Users/ann/Documents/eNGF Canary a.txt"
        var described = 0
        let locker = { described += 1; return CaptureProcess(path: "/tmp/locker") }
        engine.note(.write, on: ["/Users/ann/Documents/notes.txt"], by: locker, at: at)
        #expect(described == 0)
        engine.note(.write, on: [canary], by: locker, at: at)
        engine.note(.write, on: [canary], by: locker, at: at.addingTimeInterval(20))
        engine.note(.delete, on: [canary], by: locker, at: at.addingTimeInterval(30))
        engine.note(.write, on: [canary], by: locker, at: at.addingTimeInterval(61))
        let events = engine.drain()
        #expect(events.map(\.action) == [.write, .delete, .write] && events.first?.process.path == "/tmp/locker" && events.first?.path == canary)
    }

    @Test func eNGFItselfAndAWatchThatIsOffReportNothing() {
        let canary = "/Users/ann/Documents/eNGF Canary a.txt"
        let own = CaptureProcess(path: "/Applications/eNGF.app/Contents/MacOS/eNGF", signingID: "io.github.usenetj23.engf.app", teamID: "ABCDE12345",
                                 isHardenedRuntime: true, isNameProven: true)
        let engine = engine()
        engine.note(.delete, on: [canary], by: { own }, at: at)
        var unsigned = own; unsigned.isHardenedRuntime = false
        engine.note(.delete, on: [canary], by: { unsigned }, at: at)
        #expect(engine.drain().count == 1)
        let off = self.engine(watching: false)
        off.note(.write, on: [canary], by: { CaptureProcess(path: "/tmp/locker") }, at: at)
        #expect(off.drain().isEmpty)
    }

    @Test func thePolicyIsCheckedAndTurningTheWatchOffNeedsAnAdministrator() throws {
        var many = config(); many.canaryPaths = (0...CaptureAccessConfig.maximumCanaries).map { "/Users/ann/\($0).txt" }
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(many)) == nil)
        var empty = config(); empty.canaryPaths = [""]
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(empty)) == nil)
        #expect(CaptureAccessConfig(data: try JSONEncoder().encode(config())) == config())
        let old = Data(#"{"mode":"off","rules":[],"ownBundleID":"x"}"#.utf8)
        #expect(CaptureAccessConfig(data: old)?.watchesCanaries == false)
        #expect(config(watching: false).weakens(comparedTo: config()) && !config().weakens(comparedTo: config(watching: false)) && !config().isOff && config(watching: false).isOff)
        var moved = config(); moved.canaryPaths = ["/Users/ann/Desktop/eNGF Canary b.txt"]
        #expect(!moved.appliesTheSamePolicy(as: config()) && !moved.weakens(comparedTo: config()))
    }

    @Test func reportsCarryCanariesAndAnOlderExtensionsReportsStillDecode() throws {
        let change = CanaryEvent(process: CaptureProcess(path: "/tmp/locker"), action: .rename, path: "/Users/ann/x.txt", at: at)
        let sent = EndpointReports(canaryChanges: [change, change])
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(sent))) == sent)
        #expect(sent.halves.map(\.canaryChanges.count) == [1, 1])
        let older = Data(#"{"fileChanges":[],"notices":[],"secretReads":[]}"#.utf8)
        #expect(EndpointIPC.decodeReports(older)?.canaryChanges == [])
        var bad = change; bad.path = ""
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(canaryChanges: [bad])))) == nil)
    }
}

@Suite("Canary watch benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"))
struct CanaryWatchBenchmark {
    @Test func perThousandEvents() {
        let canaries = (0..<8).map { "/Users/ann/Documents/eNGF Canary \($0).txt" }
        let config = CaptureAccessConfig(ownBundleID: "io.github.usenetj23.engf.app", watchesCanaries: true, canaryPaths: canaries)
        let engine = CanaryEngine(config: config, places: CanaryPlaces(homes: ["/Users/ann"], canaries: canaries))
        let process = CaptureProcess(path: "/tmp/locker")
        for (label, path) in [("a canary", canaries[3]), ("another file", "/Users/ann/Documents/report.txt")] {
            let clock = ContinuousClock(), started = clock.now
            for n in 0..<100_000 { engine.note(.write, on: [path], by: { process }, at: Date(timeIntervalSince1970: Double(n))) }
            let elapsed = started.duration(to: clock.now)
            let micro = (Double(elapsed.components.seconds) * 1e6 + Double(elapsed.components.attoseconds) / 1e12) / 100
            print(String(format: "== canary watch, %@: %.1f microseconds per 1000 events", label, micro))
            _ = engine.drain()
        }
    }
}
