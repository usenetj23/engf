import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct AlertExtrasTests {
    private func alert(_ host: String) -> PendingAlert {
        PendingAlert(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .adHoc),
                     endpoint: Endpoint(host: host, ip: "203.0.113.4", port: 443, transport: .tcp))
    }

    @Test func aRunningProgramShowsItsCommandLineAndParents() throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/sleep")
        process.arguments = ["30"]
        try process.run()
        defer { process.terminate() }
        #expect(ProcessChain.commandLine(pid: process.processIdentifier) == "/bin/sleep 30")
        #expect(!ProcessChain.parents(of: process.processIdentifier).isEmpty)
    }

    @Test func aWaitingAlertCanBePicked() throws {
        let queue = AlertQueue()
        let m = AppModel(store: try Store(location: .memory), evaluator: RuleEngineEvaluator(), alertQueue: queue)
        let first = alert("a.example.com"), second = alert("b.example.com")
        queue.enqueue(first); queue.enqueue(second)
        m.showAlert(second.id)
        #expect(queue.current?.id == second.id)
    }
}
