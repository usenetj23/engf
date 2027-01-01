import Foundation
import Testing
@testable import ENGFCore

struct AutostartWatchTests {
    private let at = Date(timeIntervalSince1970: 1_000)
    private let editor = CaptureProcess(path: "/usr/bin/vim")
    private let hooks = "/Library/Preferences/com.apple.loginwindow.plist"

    private func engine(watching: Bool = true) -> AutostartEngine {
        AutostartEngine(config: CaptureAccessConfig(ownBundleID: "x", watchesAutostart: watching), places: AutostartPlaces(homes: ["/Users/ann"]))
    }

    private func note(_ engine: AutostartEngine, _ path: String, by process: CaptureProcess? = nil, list: [String: Any]? = nil,
                      after seconds: TimeInterval = 0) {
        engine.note(on: [path], by: { process ?? editor }, startedBy: { "/bin/zsh" }, read: { _ in list }, at: at.addingTimeInterval(seconds))
    }

    @Test func theWatchedPlacesAreListedForTheKernel() {
        let places = AutostartPlaces(homes: ["/Users/ann"])
        #expect(places.files.contains("/Users/ann/.zshrc") && places.files.contains("/private/etc/zprofile") && places.files.contains(hooks))
        #expect(places.files.contains("/private/var/root/.zshrc") && places.files.contains("/private/etc/zshrc_Apple_Terminal"))
        #expect(places.folders == ["/private/var/at/tabs/"])
        #expect(places.find(["/Users/ann/.zsh_history", "/private/var/at/tabs/ann"])?.found == .cron)
        #expect(places.find(["/private/var/at/tabs/tmp.4711"]) == nil)
    }

    @Test func aChangeIsReportedOncePerProgramFileAndMinuteWithItsStarter() {
        let engine = engine()
        note(engine, "/Users/ann/.zshrc")
        note(engine, "/Users/ann/.zshrc", after: 30)
        note(engine, "/private/var/at/tabs/ann", by: CaptureProcess(path: "/usr/bin/crontab"))
        note(engine, "/Users/ann/.zshrc", after: 61)
        note(engine, "/Users/ann/notes.txt")
        let events = engine.drain()
        #expect(events.map(\.place) == [.shellStartup, .cronTable, .shellStartup])
        #expect(events.first?.startedBy == "/bin/zsh" && events.first?.path == "/Users/ann/.zshrc")
    }

    @Test func onlyAHookThatChangesCountsAndItsValueStaysHere() {
        let engine = engine()
        engine.seedHooks { $0 == hooks ? ["LoginHook": "/opt/old.sh"] : nil }
        note(engine, hooks, list: ["LoginHook": "/opt/old.sh", "lastUserName": "ann"])
        note(engine, hooks, list: ["LoginHook": "/opt/old.sh", "LogoutHook": "/tmp/new.sh"], after: 120)
        note(engine, hooks, list: [:], after: 240)
        note(engine, hooks, list: ["LoginHook": "/tmp/again.sh"], after: 360)
        let events = engine.drain()
        #expect(events.map(\.place) == [.logoutHook, .loginHook])
        let data = (try? JSONEncoder().encode(events)) ?? Data()
        #expect(!String(decoding: data, as: UTF8.self).contains("/tmp/"))
    }

    @Test func macOSItselfAndAWatchThatIsOffReportNothing() {
        let installer = CaptureProcess(path: "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/system_installd",
                                       isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let engine = engine()
        note(engine, "/private/etc/zshrc", by: installer)
        #expect(engine.drain().isEmpty)
        let off = self.engine(watching: false)
        note(off, "/Users/ann/.zshrc")
        #expect(off.drain().isEmpty)
    }

    @Test func aHookWrittenThroughCfprefsdIsReported() {
        let cfprefsd = CaptureProcess(path: "/usr/sbin/cfprefsd", isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let engine = engine()
        engine.seedHooks { _ in nil }
        note(engine, hooks, by: cfprefsd, list: ["LoginHook": "/x"])
        let events = engine.drain()
        #expect(events.map(\.place) == [.loginHook] && events.first?.bySystemDaemon == nil)
        #expect(events.first.map { SystemNoticeFindings.finding(for: $0, program: "cfprefsd").severity } == .warning)
    }

    @Test func otherSystemDaemonsAreInfoAndShellsStartedByLaunchdAreWarnings() {
        let daemon = CaptureProcess(path: "/usr/libexec/mobileassetd", isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let shell = CaptureProcess(path: "/bin/sh", isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let defaults = CaptureProcess(path: "/usr/bin/defaults", isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: true)
        let engine = engine()
        note(engine, "/private/etc/zshrc", by: daemon)
        note(engine, "/Users/ann/.zshrc", by: shell)
        note(engine, "/private/var/root/.zshrc", by: defaults)
        let events = engine.drain()
        #expect(events.map(\.bySystemDaemon) == [true, nil, nil])
        #expect(events.map { SystemNoticeFindings.finding(for: $0, program: "x").severity } == [.info, .warning, .warning])
    }

    @Test func theFindingNamesTheProgramAndNeverTheContents() {
        let shell = AutostartEvent(process: editor, startedBy: "/bin/zsh", place: .shellStartup, path: "/Users/ann/.zshrc", at: at)
        let finding = SystemNoticeFindings.finding(for: shell, program: "vim")
        #expect(finding.kind == .autostartChanged && finding.severity == .warning && finding.appNames == ["vim"])
        #expect(finding.message == "vim changed the shell startup file /Users/ann/.zshrc. It was started by zsh.")
        let hook = AutostartEvent(process: editor, place: .loginHook, path: hooks, at: at)
        #expect(SystemNoticeFindings.finding(for: hook, program: "defaults").message == "defaults set the login hook of macOS (com.apple.loginwindow.plist).")
        for text in [finding.message, finding.kind.title, finding.kind.builtInExplanation] {
            #expect(!text.contains { "\u{2014}\u{2013}\u{00B7}\u{2022}".contains($0) })
        }
    }

    @Test func reportsAndPolicyCarryTheWatch() throws {
        let event = AutostartEvent(process: editor, place: .cronTable, path: "/private/var/at/tabs/ann", at: at)
        let sent = EndpointReports(autostartChanges: [event])
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(sent))) == sent)
        var long = event; long.startedBy = String(repeating: "a", count: 5_000)
        #expect(EndpointIPC.decodeReports(try #require(EndpointIPC.encode(EndpointReports(autostartChanges: [long])))) == nil)
        let on = CaptureAccessConfig(ownBundleID: "x", watchesAutostart: true), off = CaptureAccessConfig(ownBundleID: "x")
        #expect(!on.isOff && off.isOff && off.weakens(comparedTo: on) && !on.weakens(comparedTo: off) && !on.appliesTheSamePolicy(as: off))
        #expect(CaptureAccessConfig(data: Data(#"{"mode":"off","rules":[],"ownBundleID":"x"}"#.utf8))?.watchesAutostart == false)
    }
}

@Suite("Autostart watch benchmark", .enabled(if: ProcessInfo.processInfo.environment["ENGF_BENCH"] == "1"))
struct AutostartWatchBenchmark {
    @Test func perThousandEvents() {
        let engine = AutostartEngine(config: CaptureAccessConfig(ownBundleID: "x", watchesAutostart: true),
                                     places: AutostartPlaces(homes: (0..<4).map { "/Users/user\($0)" }))
        let process = CaptureProcess(path: "/usr/bin/vim")
        for (label, path) in [("a shell startup file", "/Users/user2/.zshrc"), ("another file", "/Users/user2/Documents/a.txt")] {
            let clock = ContinuousClock(), started = clock.now
            for n in 0..<100_000 {
                engine.note(on: [path], by: { process }, startedBy: { nil }, read: { _ in nil }, at: Date(timeIntervalSince1970: Double(n)))
            }
            let elapsed = started.duration(to: clock.now)
            let micro = (Double(elapsed.components.seconds) * 1e6 + Double(elapsed.components.attoseconds) / 1e12) / 100
            print(String(format: "== autostart watch, %@: %.1f microseconds per 1000 events", label, micro))
            _ = engine.drain()
        }
    }
}
