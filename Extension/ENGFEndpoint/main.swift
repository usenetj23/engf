import Foundation
import ENGFCore
import os

let server = EndpointIPCServer.shared
server.start()
server.setClientRunning(ESClient.start(engine: server.engine))
dispatchMain()
