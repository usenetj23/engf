import Foundation
import Testing
@testable import ENGFCore

@Suite("Universal code hashes") struct UniversalCodeHashTests {
    private static let program = "/bin/sleep"

    private func running(_ body: (Int32) throws -> Void) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: Self.program)
        process.arguments = ["30"]
        try process.run()
        defer { process.terminate(); process.waitUntilExit() }
        try body(process.processIdentifier)
    }

    @Test func theHashOfAFileIsTheOneItsProcessRunsWith() throws {
        try running { pid in
            let kernel = try #require(AppIdentityResolver.runningCodeHash(pid: pid))

            #expect(AppIdentityResolver.codeHash(executablePath: Self.program) == kernel)
            #expect(AppIdentityResolver.codeHashes(executablePath: Self.program).contains(kernel))
            #expect(AppIdentityResolver().identity(executablePath: Self.program).signing.cdhash == kernel)
            #expect(AppIdentityResolver().identity(pid: pid, fallbackName: "sleep").signing.cdhash == kernel)
        }
    }

    @Test func everySliceIsListed() {
        #expect(AppIdentityResolver.codeHashes(executablePath: Self.program).count > 1)
        #expect(AppIdentityResolver.codeHashes(executablePath: "/nonexistent/engf-test").isEmpty)
    }

    @Test func tidyUpAcceptsAPinToAnySliceOfAnUnchangedFile() {
        let tool = AppIdentity(name: "tool", tileHex: "#000000", path: "/usr/local/bin/tool", signing: CodeSigning(kind: .adHoc, cdhash: "aa"))
        let rule = Fx.rule(.allow, app: .app(tool.ref()))

        let kept = RuleAnalyzer.suggestions(rules: [rule], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true }, codeHashes: { _ in ["aa", "bb"] })
        let changed = RuleAnalyzer.suggestions(rules: [rule], groups: [Fx.group], now: Fx.t0, appInstalled: { _ in true }, codeHashes: { _ in ["bb"] })

        #expect(kept.isEmpty)
        #expect(changed.map(\.kind) == [.programChanged])
    }
}
