import Foundation
import Testing
@testable import ENGFCore

struct FileProtectionTests {
    private let data = "/Users/ann/Library/Application Support/eNGF"
    private let places = ProtectedPlaces(homes: ["/Users/ann", "/", "relative"], extensionIDs: ["io.example.engf.app.filter"])
    private let tool = CaptureProcess(path: "/opt/tool", signingID: "tool", teamID: "ZZZZZZZZZZ", isHardenedRuntime: true, isNameProven: true)
    private let app = CaptureProcess(path: "/Applications/eNGF.app/Contents/MacOS/eNGF", signingID: "io.example.engf.app",
                                     teamID: "ABCDE12345", isHardenedRuntime: true, isNameProven: true)

    private func config(_ mode: CaptureAccessMode) -> CaptureAccessConfig {
        CaptureAccessConfig(ownTeamID: "ABCDE12345", ownBundleID: "io.example.engf.app", protectionMode: mode)
    }

    private func engine(_ mode: CaptureAccessMode = .enforce) -> FileProtectionEngine { FileProtectionEngine(config: config(mode), places: places) }

    @Test func placesEndAtComponents() {
        #expect(places.dataFolders.count == 2)
        #expect(places.place(of: data) == .data && places.place(of: data + "/engf.sqlite") == .data)
        #expect(places.place(of: data + "-other/x") == nil)
        #expect(places.place(of: "/Library/Application Support/io.example.engf.app.filter/policy.json") == .data)
        #expect(places.place(of: "/Applications/eNGF.app/Contents/Info.plist") == .app)
        #expect(places.place(of: "/Applications/eNGF.app.bak") == nil)
    }

    @Test func recordingsStayOpenButTheirFoldersDoNot() {
        #expect(places.place(of: data + "/Captures/a.pcap") == nil)
        #expect(places.place(of: data + "/Captures") == .data)
        #expect(places.place(of: data + "/Captures2/a") == .data)
    }

    @Test func movingAParentOrMountingOverItCounts() {
        #expect(places.placeMoved(with: "/Users/ann/Library") == .data)
        #expect(places.place(of: "/Users/ann/Library") == nil)
        #expect(places.placeHidden(byMountAt: "/Users/ann") == .data)
        #expect(places.placeHidden(byMountAt: data + "/Captures") == .data)
        #expect(places.placeHidden(byMountAt: "/Applications") == .app)
        #expect(places.placeHidden(byMountAt: "/Volumes/USB") == nil)
    }

    @Test(arguments: FileAction.allCases) func enforceDeniesOthersAndMonitorOnlyReports(action: FileAction) throws {
        let enforcing = engine(), watching = engine(.monitor), off = engine(.off)
        #expect(!enforcing.allows(action, on: [data], isExact: true, by: { tool }))
        #expect(watching.allows(action, on: [data], isExact: true, by: { tool }))
        #expect(off.allows(action, on: [data], isExact: true, by: { tool }))
        #expect(try #require(enforcing.drain().first).denied && !(try #require(watching.drain().first).denied))
        #expect(off.drain().isEmpty)
    }

    @Test func eitherPathOfARenameCountsAndTheProgramIsOnlyReadWhenNeeded() {
        let engine = engine()
        #expect(!engine.allows(.rename, on: ["/tmp/evil.sqlite", data + "/engf.sqlite"], isExact: true, by: { tool }))
        #expect(!engine.allows(.rename, on: ["/Users/ann/Library/Application Support", "/tmp/x"], isExact: true, by: { tool }))
        var wasRead = false
        #expect(engine.allows(.write, on: ["/tmp/x"], isExact: true, by: { wasRead = true; return tool }))
        #expect(!wasRead)
    }

    @Test func aPathCutShortCountsAsProtected() {
        #expect(!engine().allows(.write, on: ["/Users/ann/Library/Appl"], isExact: false, by: { tool }))
    }

    @Test func eNGFNeedsItsTeamItsIdentifierAndAnEnforcedSignature() {
        #expect(engine().allows(.write, on: [data], isExact: true, by: { app }))
        var soft = app; soft.isHardenedRuntime = false
        var foreign = app; foreign.teamID = "ZZZZZZZZZZ"
        var lookalike = app; lookalike.signingID = "io.example.engf.appevil"
        for process in [soft, foreign, lookalike] {
            #expect(!engine().allows(.write, on: [data], isExact: true, by: { process }))
        }
    }

    @Test func updaterAndFinderMayReplaceTheAppOnly() {
        let bundle = "/Applications/eNGF.app"
        let finder = CaptureProcess(path: "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", signingID: "com.apple.finder", isPlatformBinary: true)
        let updater = CaptureProcess(path: bundle + "/x/Autoupdate", signingID: "Autoupdate-5555", teamID: "ABCDE12345", isHardenedRuntime: true, isNameProven: true)
        for process in [finder, updater] {
            #expect(engine().allows(.rename, on: [bundle], isExact: true, by: { process }))
            #expect(!engine().allows(.write, on: [data], isExact: true, by: { process }))
        }
        var otherTeam = updater; otherTeam.teamID = "ZZZZZZZZZZ"
        var fakeFinder = finder; fakeFinder.isPlatformBinary = false
        for process in [otherTeam, fakeFinder] { #expect(!engine().allows(.rename, on: [bundle], isExact: true, by: { process })) }
    }

    @Test func appleDaemonsPassButAppleToolsAUserRunsDoNot() {
        let backupd = CaptureProcess(path: "/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd", signingID: "com.apple.backupd",
                                     isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let rm = CaptureProcess(path: "/bin/rm", signingID: "com.apple.rm", isPlatformBinary: true, runsAsRoot: true)
        #expect(engine().allows(.write, on: [data], isExact: true, by: { backupd }))
        #expect(!engine().allows(.delete, on: [data], isExact: true, by: { rm }))
    }

    @Test func oneReportPerProgramActionAndMinute() {
        let engine = engine(), start = Date(timeIntervalSince1970: 1_000)
        func write(_ action: FileAction, after seconds: TimeInterval) {
            _ = engine.allows(action, on: [data], isExact: true, by: { tool }, at: start.addingTimeInterval(seconds))
        }
        write(.write, after: 0); write(.write, after: 30); write(.delete, after: 30); write(.write, after: 61)
        #expect(engine.drain().map(\.action) == [.write, .delete, .write])
    }

    @Test func aFullReportQueueDropsTheOldestAndCounts() {
        var queue = ReportQueue<Int>()
        for number in 0...FilterLimits.captureAccessQueue { queue.append(number) }
        let dropped = queue.dropped
        #expect(dropped > 0)
        let kept = queue.drain()
        #expect(kept.first == dropped && kept.last == FilterLimits.captureAccessQueue && queue.drain().isEmpty)
    }
}

private extension ProtectedPlaces {
    func place(of path: String) -> Place? { touched(.write, [path], isExact: true)?.place }
    func placeMoved(with path: String) -> Place? { touched(.rename, [path], isExact: true)?.place }
    func placeHidden(byMountAt path: String) -> Place? { touched(.mount, [path], isExact: true)?.place }
}
