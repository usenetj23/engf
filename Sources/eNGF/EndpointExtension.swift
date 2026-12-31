import Foundation
import SystemExtensions
import ENGFCore
import os

nonisolated final class EndpointExtension: NSObject, EndpointAppXPC, @unchecked Sendable {
    static let bundleURL = Bundle.main.bundleURL
        .appending(path: "Contents/Library/SystemExtensions/\(EndpointIPC.extensionFileName)")
    static var isEmbedded: Bool { EndpointIPC.isEmbedded(in: Bundle.main.bundleURL) }
    static let serviceName: String? = EndpointIPC.machServiceName(extensionInfo: Bundle(url: bundleURL)?.infoDictionary)

    static var peerRequirement: String? {
        OwnSignature.teamID.map { EndpointIPC.peerRequirement(identifier: EndpointIPC.extensionBundleID, teamID: $0) }
    }

    static var cannotInstall: String? {
        if !isEmbedded { return String(localized: "The Endpoint Security extension is not part of this build") }
        if OwnSignature.teamID == nil || serviceName == nil { return String(localized: "This build is not signed by a developer team") }
        return nil
    }

    private let queue = DispatchQueue(label: "\(FilterIPC.appBundleID).endpoint")
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "endpoint")
    private let report: @Sendable (CaptureAccessState) -> Void
    private let notices: @Sendable ([CaptureAccessEvent]) -> Void
    private let dropped: @Sendable (Int) -> Void
    private let lost: @Sendable (Int) -> Void
    private let capabilities: @Sendable (EndpointCapabilities) -> Void
    private let reports: @Sendable (EndpointReports) -> Void
    private let applied: @Sendable (CaptureAccessConfig?) -> Void
    private let paused: @Sendable ([EncryptionEvent]) -> Void
    private var reportedInForce: CaptureAccessConfig?

    private var machine = EndpointLifecycle(unavailable: EndpointExtension.cannotInstall)
    private var activation: ExtensionRequest?
    private var query: ExtensionQuery?
    private var connection: NSXPCConnection?
    private var statusCheck: DispatchWorkItem?
    private var statusRequest = 0
    private var statusAnswered = 0
    static let statusTimeout: TimeInterval = 15

    init(report: @escaping @Sendable (CaptureAccessState) -> Void, notices: @escaping @Sendable ([CaptureAccessEvent]) -> Void,
         dropped: @escaping @Sendable (Int) -> Void, lost: @escaping @Sendable (Int) -> Void,
         capabilities: @escaping @Sendable (EndpointCapabilities) -> Void, reports: @escaping @Sendable (EndpointReports) -> Void,
         applied: @escaping @Sendable (CaptureAccessConfig?) -> Void, paused: @escaping @Sendable ([EncryptionEvent]) -> Void) {
        self.report = report
        self.notices = notices
        self.dropped = dropped
        self.lost = lost
        self.capabilities = capabilities
        self.reports = reports
        self.applied = applied
        self.paused = paused
    }

    func apply(_ config: CaptureAccessConfig?) {
        queue.async { [self] in feed(.wish(config)) }
    }

    func command(_ command: CaptureAccessCommand) {
        queue.async { [self] in feed(.command(command)) }
    }

    private func feed(_ input: EndpointLifecycle.Input) {
        for effect in machine.handle(input) { perform(effect) }
        if machine.inForce != reportedInForce {
            reportedInForce = machine.inForce
            applied(machine.inForce)
        }
    }

    private func perform(_ effect: EndpointLifecycle.Effect) {
        switch effect {
        case .requestActivation: requestActivation()
        case .requestRemoval: requestRemoval()
        case .queryInstalled: queryInstalled()
        case .connect: connect()
        case .disconnect: dropConnection()
        case .sendPolicy(let config): send(config)
        case .askStatus(let delay): askStatus(after: delay)
        case .scheduleReconnect(let delay):
            queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.feed(.reconnectDue) }
        case .scheduleOffDeadline(let delay, let generation):
            queue.asyncAfter(deadline: .now() + delay) { [weak self] in self?.feed(.offDeadline(generation: generation)) }
        case .report(let state): report(state)
        case .reportDropped(let count): dropped(count)
        case .reportLost(let count): lost(count)
        case .reportCapabilities(let states): capabilities(states)
        }
    }


    private func requestActivation() {
        log.notice("activation requested for \(EndpointIPC.extensionBundleID, privacy: .public)")
        activation = ExtensionRequest(installing: true, identifier: EndpointIPC.extensionBundleID, queue: queue) { [weak self] answer in
            guard let controller = self else { return }
            if case .waitingForUser = answer {} else { controller.activation = nil }
            controller.feed(.activation(Self.activation(answer)))
        }
    }

    private static func activation(_ answer: ExtensionRequest.Answer) -> EndpointLifecycle.Activation {
        switch answer {
        case .waitingForUser: .waitingForUser
        case .finished(.completed): .completed
        case .finished: .needsRestart
        case .failed(let error): .failed(describe(error, installing: true))
        }
    }

    private func requestRemoval() {
        activation = nil
        Task { [weak self] in
            let outcome: EndpointLifecycle.Removal
            do {
                outcome = try await ExtensionRequest.remove(identifier: EndpointIPC.extensionBundleID) == .willCompleteAfterReboot
                    ? .needsRestart : .completed
            } catch let error as OSSystemExtensionError where error.code == .extensionNotFound {
                outcome = .notFound
            } catch {
                outcome = .failed(Self.describe(error, installing: false))
            }
            guard let controller = self else { return }
            controller.queue.async { controller.feed(.removal(outcome)) }
        }
    }

    private func queryInstalled() {
        query = ExtensionQuery(identifier: EndpointIPC.extensionBundleID, queue: queue) { [weak self] found in
            guard let controller = self else { return }
            controller.query = nil
            let present = found.filter { !$0.isUninstalling }
            controller.feed(.found(installed: !present.isEmpty, enabled: present.contains { $0.isEnabled }))
        }
    }

    private static func describe(_ error: Error, installing: Bool) -> String {
        if (error as NSError).domain == OSSystemExtensionErrorDomain,
           (error as NSError).code == OSSystemExtensionError.unsupportedParentBundleLocation.rawValue {
            return String(localized: "Open eNGF from the Applications folder to use the extension")
        }
        return installing ? String(localized: "The extension could not be installed (\(error.localizedDescription))")
            : String(localized: "The extension could not be removed (\(error.localizedDescription))")
    }


    private func connect() {
        dropConnection()
        guard let serviceName = Self.serviceName, let requirement = Self.peerRequirement else { return }
        let link = NSXPCConnection(machServiceName: serviceName, options: [])
        link.remoteObjectInterface = NSXPCInterface(with: EndpointProviderXPC.self)
        link.exportedInterface = NSXPCInterface(with: EndpointAppXPC.self)
        link.exportedObject = self
        link.setCodeSigningRequirement(requirement)
        let token = ObjectIdentifier(link)
        let ended: @Sendable () -> Void = { [weak self] in
            guard let controller = self else { return }
            controller.queue.async { controller.linkEnded(token) }
        }
        link.invalidationHandler = ended
        link.interruptionHandler = ended
        connection = link
        link.resume()
        askStatus(after: 0)
    }

    private func linkEnded(_ token: ObjectIdentifier) {
        guard let link = connection, ObjectIdentifier(link) == token else { return }
        dropConnection()
        feed(.linkLost)
    }

    private func dropConnection() {
        statusCheck?.cancel()
        statusCheck = nil
        let link = connection
        connection = nil
        link?.invalidate()
    }

    private func askStatus(after delay: TimeInterval) {
        statusCheck?.cancel()
        let check = DispatchWorkItem { [weak self] in
            guard let controller = self, let link = controller.connection else { return }
            let token = ObjectIdentifier(link)
            controller.statusRequest &+= 1
            let request = controller.statusRequest
            controller.proxy()?.register { data in
                let status = EndpointIPC.decodeStatus(data)
                controller.queue.async {
                    guard let current = controller.connection, ObjectIdentifier(current) == token else { return }
                    controller.statusAnswered = request
                    controller.feed(.registered(status))
                    if let status { controller.paused(status.paused) }
                }
            }
            controller.queue.asyncAfter(deadline: .now() + Self.statusTimeout) {
                guard controller.statusAnswered < request, controller.statusRequest == request,
                      let current = controller.connection, ObjectIdentifier(current) == token else { return }
                controller.log.error("the extension did not answer register in time")
                controller.linkEnded(token)
            }
        }
        statusCheck = check
        queue.asyncAfter(deadline: .now() + delay, execute: check)
    }

    private func send(_ config: CaptureAccessConfig) {
        var config = config
        config.ownTeamID = OwnSignature.teamID
        config.ownBundleID = FilterIPC.appBundleID
        guard let data = EndpointIPC.encode(config) else { return }
        let authorization = PolicyAuthorization()
        guard let provider = proxy(onError: authorization.free) else { return authorization.free() }
        provider.apply(policy: data, authorization: authorization.externalForm) { [weak self] answer in
            authorization.free()
            let decoded = EndpointIPC.decodeApplyAnswer(answer)
            guard let controller = self else { return }
            controller.queue.async { controller.feed(.policyAnswer(decoded?.result, inForce: decoded?.policy, capabilities: decoded?.capabilities)) }
        }
    }

    private func proxy(onError: @escaping @Sendable () -> Void = {}) -> EndpointProviderXPC? {
        connection?.remoteObjectProxyWithErrorHandler { [log] error in
            onError()
            log.error("XPC error: \(error.localizedDescription, privacy: .public)")
        } as? EndpointProviderXPC
    }

    func deliver(reports data: Data) {
        guard let decoded = EndpointIPC.decodeReports(data) else {
            log.error("dropped reports that did not validate")
            return
        }
        queue.async { [self] in
            let wanted = machine.policy != nil ? decoded : EndpointReports(encryptions: decoded.encryptions.filter(\.isPaused))
            if !wanted.isEmpty { reports(wanted) }
        }
    }

    func deliver(processes _: Data) {}

    func deliver(events data: Data) {
        guard let events = EndpointIPC.decodeEvents(data) else {
            log.error("dropped a batch of capture notices that did not validate")
            return
        }
        queue.async { [self] in
            guard machine.policy != nil else { return }
            notices(events)
        }
    }
}
