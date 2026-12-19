import Foundation
import SystemExtensions
import ENGFCore
import os

nonisolated final class ExtensionRequest: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    enum Answer {
        case waitingForUser
        case finished(OSSystemExtensionRequest.Result)
        case failed(Error)
    }

    private let installs: Bool
    private let answer: @Sendable (Answer) -> Void
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "extension")

    init(installing installs: Bool, identifier id: String = FilterIPC.extensionBundleID, queue: DispatchQueue,
         answer: @escaping @Sendable (Answer) -> Void) {
        self.installs = installs
        self.answer = answer
        super.init()
        let request = installs
            ? OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: id, queue: queue)
            : OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: id, queue: queue)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    static func remove(identifier: String = FilterIPC.extensionBundleID) async throws -> OSSystemExtensionRequest.Result {
        let once = OSAllocatedUnfairLock<CheckedContinuation<OSSystemExtensionRequest.Result, Error>?>(initialState: nil)
        let held = OSAllocatedUnfairLock<ExtensionRequest?>(initialState: nil)
        defer { held.withLock { $0 = nil } }
        return try await withCheckedThrowingContinuation { continuation in
            once.withLock { $0 = continuation }
            let request = ExtensionRequest(installing: false, identifier: identifier, queue: .global()) { answer in
                let outcome: Result<OSSystemExtensionRequest.Result, Error>
                switch answer {
                case .waitingForUser: return
                case .finished(let result): outcome = .success(result)
                case .failed(let error): outcome = .failure(error)
                }
                once.withLock { current in defer { current = nil }; return current }?.resume(with: outcome)
            }
            held.withLock { $0 = request }
        }
    }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        guard installs else { return .cancel }
        log.notice("""
            replacing extension \(existing.bundleIdentifier, privacy: .public) \(existing.bundleShortVersion, privacy: .public) (\(existing.bundleVersion, privacy: .public)) \
            with \(ext.bundleShortVersion, privacy: .public) (\(ext.bundleVersion, privacy: .public))
            """)
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { answer(.waitingForUser) }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        answer(.finished(result))
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { answer(.failed(error)) }
}

nonisolated final class ExtensionQuery: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let found: @Sendable ([OSSystemExtensionProperties]) -> Void
    private let answered = OSAllocatedUnfairLock(initialState: false)
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "extension")

    init(identifier: String, queue: DispatchQueue, found: @escaping @Sendable ([OSSystemExtensionProperties]) -> Void) {
        self.found = found
        super.init()
        let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: identifier, queue: queue)
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    private func answer(_ properties: [OSSystemExtensionProperties]) {
        guard answered.withLock({ done in defer { done = true }; return !done }) else { return }
        found(properties)
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) { answer(properties) }

    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {}

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        log.error("properties request failed: \(error.localizedDescription, privacy: .public)")
        answer([])
    }
}
