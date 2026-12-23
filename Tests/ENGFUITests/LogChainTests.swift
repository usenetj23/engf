import Darwin
import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct LogChainTests {
    private func connection(pid: Int32?, firstSeen: Date, ancestors: [ResponsibleApp]? = nil) -> Connection {
        var app = AppIdentity(name: "tool", path: "/usr/local/bin/tool", signing: CodeSigning(kind: .adHoc))
        app.ancestors = ancestors
        var c = Connection(app: app, endpoint: Endpoint(host: "a.example", ip: "192.0.2.1", port: 443, transport: .tcp), direction: .outgoing,
                           firstSeen: firstSeen, lastSeen: firstSeen, verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        c.pid = pid
        return c
    }

    @Test func aNewRowWithoutAChainReadsTheLivingParents() {
        let entry = AppModel.logEntry(connection(pid: getpid(), firstSeen: Date()), readsParents: true)
        #expect(!entry.startedFrom.isEmpty)
        #expect(entry.startedFrom == Array(ProcessChain.parents(of: getpid()).prefix(LogEntry.chainLimit)))
    }

    @Test func theParentsAreNotReadForAKnownRow() {
        #expect(AppModel.logEntry(connection(pid: getpid(), firstSeen: Date())).startedFrom.isEmpty)
    }

    @Test func aProcessThatStartedAfterTheConnectionIsNotFollowed() {
        let before = Date(timeIntervalSince1970: 1_000)
        #expect(AppModel.logEntry(connection(pid: getpid(), firstSeen: before), readsParents: true).startedFrom.isEmpty)
    }

    @Test func theFiltersChainWins() {
        let shell = ResponsibleApp(name: "zsh", bundleID: nil, path: "/bin/zsh", signing: .apple)
        let entry = AppModel.logEntry(connection(pid: getpid(), firstSeen: Date(), ancestors: [shell]), readsParents: true)
        #expect(entry.startedFrom == ["/bin/zsh"])
    }
}
