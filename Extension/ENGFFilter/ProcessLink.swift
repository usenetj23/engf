@preconcurrency import Foundation
import ENGFCore
import os

final class ProcessLink: NSObject, EndpointAppXPC, @unchecked Sendable {
    static let shared = ProcessLink()
    private static let retryInterval: TimeInterval = 30

    let book = ProcessBook()
    private let log = Logger(subsystem: FilterIPC.extensionBundleID, category: "processes")
    private let queue = DispatchQueue(label: FilterIPC.extensionBundleID + ".processes")
    private var connection: NSXPCConnection?
    private var isStarted = false

    func start() {
        queue.async { [self] in
            guard !isStarted else { return }
            isStarted = true
            connect()
        }
    }

    private func connect() {
        guard connection == nil, let teamID = IPCServer.teamID,
              let name = FilterIPC.machServiceName(extensionInfo: Bundle.main.infoDictionary).flatMap(EndpointIPC.machServiceName(besideFilter:)) else { return }
        let link = NSXPCConnection(machServiceName: name, options: .privileged)
        link.remoteObjectInterface = NSXPCInterface(with: EndpointProviderXPC.self)
        link.exportedInterface = NSXPCInterface(with: EndpointAppXPC.self)
        link.exportedObject = self
        link.setCodeSigningRequirement(EndpointIPC.peerRequirement(identifier: EndpointIPC.extensionBundleID, teamID: teamID))
        let token = ObjectIdentifier(link)
        let ended: @Sendable () -> Void = { [weak self] in
            guard let this = self else { return }
            this.queue.async { this.linkEnded(token) }
        }
        link.invalidationHandler = ended
        link.interruptionHandler = ended
        connection = link
        link.resume()
        (link.remoteObjectProxyWithErrorHandler { _ in ended() } as? EndpointProviderXPC)?.followProcesses()
    }

    private func linkEnded(_ token: ObjectIdentifier) {
        guard let link = connection, ObjectIdentifier(link) == token else { return }
        connection = nil
        link.invalidate()
        book.linkEnded()
        InterpreterScript.shared.linkEnded()
        queue.asyncAfter(deadline: .now() + Self.retryInterval) { [weak self] in self?.connect() }
    }

    func deliver(processes data: Data) {
        guard let news = EndpointIPC.decodeProcesses(data) else {
            log.error("dropped news about processes that did not validate")
            return
        }
        book.apply(news)
        InterpreterScript.shared.apply(news)
    }

    func deliver(events _: Data) {}
    func deliver(reports _: Data) {}
}
