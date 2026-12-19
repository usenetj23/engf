import Foundation
import Testing
@testable import ENGFCore

struct FilterEventRouteTests {
    private let at = Date(timeIntervalSince1970: 1_000)

    @Test func countersAndClosingGoToTheConnectionList() {
        guard case .connection(.traffic(let id, let sent, let received, let when)) =
                FilterIPC.Event.traffic(id: "f1", bytesSent: 3, bytesReceived: 7, at: at).route else {
            Issue.record("traffic not routed to the connection list"); return
        }
        #expect(id == "f1" && sent == 3 && received == 7 && when == at)
        guard case .connection(.closed(let closed, _)) = FilterIPC.Event.closed(id: "f2", at: at).route else {
            Issue.record("close not routed to the connection list"); return
        }
        #expect(closed == "f2")
    }

    @Test func aReleasedAlertIsWithdrawn() {
        let id = UUID()
        guard case .connection(.alertWithdrawn(let withdrawn)) = FilterIPC.Event.alertClosed(id: id).route else {
            Issue.record("released alert not withdrawn"); return
        }
        #expect(withdrawn == id)
    }

    @Test func samplesWaitForTheirProgram() {
        let app = AppIdentity(name: "Example", path: "/Applications/Example.app", signing: CodeSigning(kind: .unsigned))
        guard case .sample = FilterIPC.Event.sample(app: app, bytesIn: 1, bytesOut: 2, at: at).route,
              case .sample = FilterIPC.Event.appSample(appID: app.id, bytesIn: 1, bytesOut: 2, at: at).route else {
            Issue.record("samples not routed to the traffic samples"); return
        }
    }

    @Test func aRefusedConfigurationIsReported() {
        let fault = ConfigurationFault(kind: .rejected, reason: "bad", at: at)
        guard case .connection(.configurationFault(let reported)) = FilterIPC.Event.configurationFault(fault).route else {
            Issue.record("fault not reported"); return
        }
        #expect(reported == fault)
    }
}
