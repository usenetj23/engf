import AppKit
import CoreGraphics
import Foundation
import Testing
@testable import ENGFCore

@Suite("Keyboard listeners") struct KeyboardListenersTests {
    private func tap(_ pid: Int32, mask: CGEventMask, enabled: Bool = true, target: Int32 = 0) -> CGEventTapInformation {
        var tap = CGEventTapInformation()
        (tap.tappingProcess, tap.eventsOfInterest, tap.enabled, tap.processBeingTapped) = (pid, mask, enabled, target)
        return tap
    }

    private let keyDown = CGEventMask(1) << CGEventMask(CGEventType.keyDown.rawValue)
    private let keyUp = CGEventMask(1) << CGEventMask(CGEventType.keyUp.rawValue)
    private let flags = CGEventMask(1) << CGEventMask(CGEventType.flagsChanged.rawValue)
    private let mouse = CGEventMask(1) << CGEventMask(CGEventType.leftMouseDown.rawValue)

    @Test func onlyEnabledTapsOnKeyPressesCount() {
        let taps = [tap(10, mask: keyDown), tap(11, mask: keyUp | mouse), tap(12, mask: flags), tap(13, mask: mouse),
                    tap(14, mask: keyDown, enabled: false), tap(15, mask: ~0), tap(16, mask: keyDown, target: 99), tap(0, mask: keyDown),
                    tap(17, mask: keyDown, target: 17)]
        #expect(KeyboardListeners.listening(taps) == [10, 11, 15, 16])
    }

    @Test func readingTheListNeedsNoPermission() {
        let pids = KeyboardListeners.processes()
        #expect(pids.allSatisfy { $0 > 0 })
        #expect(!KeyboardListeners.includes(pid: nil, path: ""))
    }

    @Test func aProgramInsideTheSameApplicationCounts() {
        #expect(KeyboardListeners.outermostBundle(of: "/Applications/A.app/Contents/Library/LoginItems/B.app/Contents/MacOS/B") == "/Applications/A.app")
        #expect(KeyboardListeners.outermostBundle(of: "/usr/bin/osascript") == nil)
    }

    @Test func theWarningSaysItConnects() {
        #expect(ProgramWarning.listensToKeyboard.text == "This program listens to the keys you type in other programs, and it wants to connect.")
        #expect(!ProgramWarning.of(AppIdentity(name: "x", path: "/usr/bin/true", signing: .apple), host: nil).contains(.listensToKeyboard))
    }

    @Test func costOnThisMac() {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let start = ContinuousClock.now
        let pids = KeyboardListeners.processes()
        let paths = pids.compactMap(AppIdentityResolver.executablePath(pid:))
        let elapsed = (ContinuousClock.now - start) / .milliseconds(1)
        let check = ContinuousClock.now
        _ = KeyboardListeners.includes(pid: nil, path: "/no/such/program")
        let checkElapsed = (ContinuousClock.now - check) / .milliseconds(1)
        Swift.print("KeyboardListeners: \(pids.count) listeners in \(elapsed) ms, one alert check \(checkElapsed) ms: \(paths.sorted())")
        #expect(checkElapsed < 10)
    }
}

extension KeyboardListenersTests {
    @Test func onlyTheSameExecutableOrApplicationIsTheSameProgram() {
        let terminal = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"
        #expect(!KeyboardListeners.isSameProgram(terminal, as: "/opt/homebrew/bin/curl"))
        #expect(!KeyboardListeners.isSameProgram("/Applications/iTerm.app/Contents/MacOS/iTerm2", as: "/usr/bin/ssh"))
        #expect(!KeyboardListeners.isSameProgram("/Applications/Visual Studio Code.app/Contents/MacOS/Electron", as: "/opt/homebrew/bin/node"))
        #expect(!KeyboardListeners.isSameProgram("/Applications/A.app/Contents/MacOS/A", as: "/Applications/B.app/Contents/MacOS/B"))
        #expect(!KeyboardListeners.isSameProgram("/opt/a", as: "relative"))
        #expect(KeyboardListeners.isSameProgram("/opt/homebrew/bin/curl", as: "/opt/homebrew/bin/curl"))
        #expect(KeyboardListeners.isSameProgram("/Applications/A.app/Contents/MacOS/A",
                                                as: "/Applications/A.app/Contents/Library/LoginItems/B.app/Contents/MacOS/B"))
    }

    @Test func aToolStartedByAListeningNonTerminalAppCounts() {
        #expect(KeyboardListeners.countsAsResponsible(CodeSigning(kind: .developerID, teamID: "ABCDE12345", identifier: "com.example.evil")))
        #expect(KeyboardListeners.countsAsResponsible(.adHoc))
        #expect(KeyboardListeners.countsAsResponsible(nil))
        #expect(KeyboardListeners.countsAsResponsible(CodeSigning(kind: .developerID, teamID: "ABCDE12345", identifier: "com.googlecode.iterm2")))
        #expect(KeyboardListeners.countsAsResponsible(CodeSigning(kind: .adHoc, identifier: "com.apple.Terminal")))
        #expect(!KeyboardListeners.countsAsResponsible(CodeSigning(kind: .appleSystem, identifier: "com.apple.Terminal")))
        #expect(!KeyboardListeners.countsAsResponsible(CodeSigning(kind: .developerID, teamID: "H7V7XYVQ7D", identifier: "com.googlecode.iterm2")))
        #expect(!KeyboardListeners.countsAsResponsible(CodeSigning(kind: .developerID, teamID: "UBF8T346G9", identifier: "com.microsoft.VSCode")))
    }

    @Test func onlyTheKnownSignatureMakesATerminal() {
        var development = CodeSigning(kind: .developerID, teamID: "H7V7XYVQ7D", identifier: "com.googlecode.iterm2")
        development.isDevelopment = true
        #expect(!TerminalApps.contains(development))
        #expect(!TerminalApps.contains(CodeSigning(kind: .appleSystem, identifier: "com.googlecode.iterm2")))
        #expect(!TerminalApps.contains(CodeSigning(kind: .appleSystem, identifier: "com.apple.Safari")))
        #expect(TerminalApps.isTerminal(path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal"))
        #expect(!TerminalApps.isTerminal(path: "/Applications/MyTerminal.app/Contents/MacOS/x"))
        #expect(!TerminalApps.isTerminal(path: "/Applications/Aquarium.app/Contents/MacOS/x"))
    }

    @Test func theRunningTerminalIsKnown() {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let running = NSWorkspace.shared.runningApplications.filter { ["com.apple.Terminal", "com.googlecode.iterm2"].contains($0.bundleIdentifier ?? "") }
        for app in running {
            #expect(!KeyboardListeners.countsAsResponsible(KeyboardListeners.runningSigning(pid: app.processIdentifier)), "\(app.bundleIdentifier ?? "")")
        }
    }
}
