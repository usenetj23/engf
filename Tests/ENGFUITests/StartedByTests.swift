import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

struct StartedByTests {
    @Test func theLogKeepsWhoStartedTheProgram() async throws {
        let store = try Store(location: .memory)
        let entry = LogEntry(at: Date(), appID: "curl", appName: "curl", action: .allow, host: "example.com", ip: "203.0.113.4",
                             port: 443, transport: .tcp, direction: .outgoing, interface: "en0", country: "", reason: "",
                             startedBy: "/Applications/iTerm.app/Contents/MacOS/iTerm2")
        try await store.append(log: [entry])
        let kept = try #require(try await store.logEntries(LogQuery(), since: .distantPast).first)
        #expect(kept.startedBy == entry.startedBy)
        #expect(kept.startedByName == "iTerm")
    }
}
