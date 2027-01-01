import Foundation
import Testing
@testable import ENGFCore

@Suite("Defense in depth") struct DefenseInDepthTests {
    @Test func openCTIBaseRequiresHTTPSOrLoopbackHTTP() {
        #expect(ThreatIntelFetcher.openCTIBaseURL("https://opencti.example:8080") != nil)
        #expect(ThreatIntelFetcher.openCTIBaseURL("http://127.0.0.1:8080") != nil)
        #expect(ThreatIntelFetcher.openCTIBaseURL("http://localhost:8080") != nil)
        #expect(ThreatIntelFetcher.openCTIBaseURL("http://example.com") == nil)
        #expect(ThreatIntelFetcher.openCTIBaseURL("file:///etc/passwd") == nil)
        #expect(ThreatIntelFetcher.openCTIBaseURL("https://") == nil)
    }

    @Test func aiEndpointRequiresHTTPSOrLoopbackHTTP() throws {
        #expect(try AlertExplainer.endpoint("chat/completions", base: "https://api.example.com/v1").scheme == "https")
        #expect(try AlertExplainer.endpoint("chat/completions", base: "http://127.0.0.1:8000").host == "127.0.0.1")
        #expect(try AlertExplainer.endpoint("chat/completions", base: "http://localhost:11434").host == "localhost")
        #expect(throws: (any Error).self) { try AlertExplainer.endpoint("chat/completions", base: "http://example.com") }
        #expect(throws: (any Error).self) { try AlertExplainer.endpoint("chat/completions", base: "file:///etc/passwd") }
    }

    @Test func aiSanitizerStripsControlsAndNewlinesAndCapsLength() {
        let cleaned = AlertExplainer.oneLine("bad\nname\r\u{0}with\u{7}controls", limit: 100)
        #expect(!cleaned.contains("\n") && !cleaned.contains("\r") && !cleaned.contains("\0"))
        #expect(!cleaned.unicodeScalars.contains { CharacterSet.controlCharacters.contains($0) })
        #expect(AlertExplainer.oneLine(String(repeating: "a", count: 300), limit: 10).count == 10)
    }

    @Test func telemetryIsFencedAndInstructionNamesItUntrusted() {
        let fenced = AlertExplainer.telemetry("App: Example")
        #expect(fenced.hasPrefix("<telemetry>\n") && fenced.hasSuffix("\n</telemetry>"))
        #expect(AlertExplainer.untrustedDataInstruction.contains("<telemetry>"))
        #expect(AlertExplainer.untrustedDataInstruction.contains("untrusted"))
        #expect(AlertExplainer.untrustedDataInstruction.contains("RECOMMENDATION"))
    }

    @Test func liveCaptureDefaultsToSystemTcpdump() throws {
        let shell = try LiveCapture.shellCommand(spec: CaptureSpec(seconds: 5), path: "/tmp/a.pcap", user: "ana", stopFile: "/tmp/stop")
        #expect(shell.hasPrefix("/usr/sbin/tcpdump "))
        #expect(LiveCapture.defaultTool == "/usr/sbin/tcpdump")
    }

    @Test func liveCaptureRejectsCRLFAndNULInputs() {
        for bad in ["a\rb", "a\nb", "a\0b"] {
            #expect(throws: LiveCapture.CommandError.invalidInput) {
                try LiveCapture.shellCommand(spec: CaptureSpec(), path: bad, user: "ana", stopFile: "/tmp/stop")
            }
            #expect(throws: LiveCapture.CommandError.invalidInput) {
                try LiveCapture.shellCommand(spec: CaptureSpec(), path: "/tmp/a.pcap", user: "ana", stopFile: bad)
            }
            #expect(throws: LiveCapture.CommandError.invalidInput) {
                try LiveCapture.shellCommand(spec: CaptureSpec(), path: "/tmp/a.pcap", user: "ana", stopFile: "/tmp/stop", tool: bad)
            }
        }
    }

    @Test func appleScriptEscapesCRLF() {
        let script = LiveCapture.appleScript(running: "echo a\rb\necho c")
        #expect(!script.contains("\r") && !script.contains("\n"))
        #expect(script.contains("\\r") && script.contains("\\n"))
    }

    @Test func socketDirectoryIsCreatedPrivate() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("engf-sock-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        try ControlServer.ensureSocketDirectory(for: root.appendingPathComponent("engfctl.sock").path)
        let permissions = try #require(try FileManager.default.attributesOfItem(atPath: root.path)[.posixPermissions] as? Int)
        #expect(permissions == 0o700)
    }

    @Test func storeDirectoryIsCreatedPrivate() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("engf-store-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        _ = try Store(location: .file(root.appendingPathComponent("engf.sqlite")))
        let permissions = try #require(try FileManager.default.attributesOfItem(atPath: root.path)[.posixPermissions] as? Int)
        #expect(permissions == 0o700)
    }
}
