import Foundation
import ENGFCore

enum ClientStarter {
    static let retryInterval: TimeInterval = 10
    static let queue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".start")

    static func run(_ server: EndpointIPCServer) {
        let state = ESClient.start(engine: server.engine, table: server.table)
        server.setClientState(state)
        guard state != .running, state.isRetryable else { return }
        queue.asyncAfter(deadline: .now() + retryInterval) { run(server) }
    }
}

EndpointIPCServer.shared.start()
ClientStarter.queue.async { ClientStarter.run(EndpointIPCServer.shared) }
dispatchMain()
