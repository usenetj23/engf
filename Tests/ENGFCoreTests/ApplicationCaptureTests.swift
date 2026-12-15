import Foundation
import Testing
@testable import ENGFCore

@Suite("Capture of one application") struct ApplicationCaptureTests {
    @Test func namesOnlyWhatCanBeWrittenSafelyAndShortensAsTheKernelDoes() throws {
        let spec = CaptureSpec(processNames: ["Safari", "com.apple.WebKit.Networking", "a\" or proc=\"b", "Tool (x)", "$(id)"],
                               processIDs: [42, -1, 42])
        let expression = try #require(try spec.processExpression())
        #expect(expression == """
        eproc="Safari" or proc="Safari" or eproc="com.apple.WebKit.Networking" or proc="com.apple.WebKit.Networking" or \
        eproc="com.apple.WebKit" or proc="com.apple.WebKit" or epid=42 or pid=42
        """)
    }

    @Test func neverFallsBackToCapturingEverything() {
        #expect(throws: CaptureSpec.Invalid.application) { try CaptureSpec(processNames: ["$(id)"], processIDs: []).validate() }
        #expect(throws: CaptureSpec.Invalid.application) {
            try CaptureSpec(interface: "en0", processNames: ["Safari"]).validate()
        }
    }

    @Test func buildsAPktapCommandWithTheFilterQuoted() throws {
        let spec = CaptureSpec(seconds: 5, maxPackets: 0, processNames: ["Safari"])
        let shell = try LiveCapture.shellCommand(spec: spec, path: "/tmp/a.pcapng", user: "me", stopFile: "/tmp/stop")
        #expect(shell.contains("-i pktap,all -Q 'eproc=\"Safari\" or proc=\"Safari\"'"))
    }

    @Test func oldSavedCapturesStillDecodeAndHelpersBelongToTheirApplication() throws {
        let old = try JSONEncoder().encode(CaptureSpec())
        #expect(try JSONDecoder().decode(CaptureSpec.self, from: old).processNames == nil)
        #expect(AppProcesses.bundle(of: "/Applications/A.app/Contents/Frameworks/H.app/Contents/MacOS/H") == "/Applications/A.app")
        #expect(AppProcesses.bundle(of: "/usr/bin/curl") == nil)
    }
}

@Suite("Programs of an application") struct AppProcessesWalkTests {
    private func make(_ root: URL, _ files: [String], executable: Bool = true) throws {
        for file in files {
            let url = root.appendingPathComponent(file)
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            FileManager.default.createFile(atPath: url.path, contents: Data("x".utf8), attributes: [.posixPermissions: executable ? 0o755 : 0o644])
        }
    }

    @Test func findsProgramsInTheKnownFoldersAndSkipsTheRest() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("walk-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Big.app")
        try make(app, ["Contents/MacOS/Big", "Contents/Helpers/Tool", "Contents/Helpers/Nested.app/Contents/MacOS/Nested",
                       "Contents/Library/LoginItems/Login.app/Contents/MacOS/Login",
                       "Contents/XPCServices/Svc.xpc/Contents/MacOS/Svc",
                       "Contents/Frameworks/F.framework/Versions/A/Helpers/Deep.app/Contents/MacOS/Deep"])
        try make(app, ["Contents/Resources/Hidden.app/Contents/MacOS/Hidden", "Contents/PlugIns/P.appex/Contents/MacOS/Plug"])
        try make(app, ["Contents/Helpers/data.txt"], executable: false)
        let found = await AppProcesses.ofAsync(executablePath: app.path + "/Contents/MacOS/Big")
        #expect(Set(found.names) == ["Big", "Tool", "Nested", "Login", "Svc"])
    }

    @Test func helpersOfEmbeddedFrameworksAndGenericNamesAreNotTheApps() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("walk-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Chat.app")
        try make(app, ["Contents/MacOS/Chat", "Contents/Frameworks/Chat Helper.app/Contents/MacOS/Chat Helper",
                       "Contents/Frameworks/Electron Helper (Renderer).app/Contents/MacOS/Electron Helper (Renderer)",
                       "Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate",
                       "Contents/Frameworks/Sparkle.framework/Versions/B/Updater.app/Contents/MacOS/Updater"])
        let found = await AppProcesses.ofAsync(executablePath: app.path + "/Contents/MacOS/Chat")
        #expect(Set(found.names) == ["Chat", "Chat Helper"])
    }
}
