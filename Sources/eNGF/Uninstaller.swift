import AppKit
@preconcurrency import NetworkExtension
import ServiceManagement
import SystemExtensions
import ENGFCore
import ENGFUI
import os

@MainActor
final class Uninstaller: AppUninstaller {
    private unowned let model: AppModel
    private let log = Logger(subsystem: FilterIPC.appBundleID, category: "uninstall")
    private var running = false

    init(model: AppModel) { self.model = model }

    func uninstall(keepingData: Bool) async {
        guard !running else { return }
        running = true
        for window in NSApp.windows where window.isVisible { window.orderOut(nil) }
        await model.stop()
        var notes: [String] = []
        if NetworkExtensionBackend.extensionIsEmbedded, NetworkExtensionBackend.extensionCodeRequirement != nil {
            await Self.removeExtensionState()
            if let folder = Self.extensionFolder, FileManager.default.fileExists(atPath: folder.path) {
                notes.append("The filter’s saved rules are still in /Library/Application Support/\(FilterIPC.extensionBundleID). "
                             + "Only an administrator can delete that folder.")
            }
            do {
                if try await SystemExtensionDeactivation().run() == .willCompleteAfterReboot {
                    notes.append("Restart your Mac to finish removing the filter extension.")
                }
            } catch {
                await failed(error)
                return
            }
            await Self.removeNetworkSettings(log: log)
        }
        notes += await model.removeSystemChanges(keepingData: keepingData)
        do { try await SMAppService.mainApp.unregister() } catch { log.notice("login item: \(error.localizedDescription, privacy: .public)") }
        removeUserFiles(keepingData: keepingData)
        let app = Bundle.main.bundleURL
        do {
            _ = try await NSWorkspace.shared.recycle([app])
        } catch {
            log.error("moving the app to the Trash failed: \(error.localizedDescription, privacy: .public)")
            notes.append("Drag eNGF from \(app.deletingLastPathComponent().path) to the Trash.")
        }
        let done = keepingData
            ? "Its filter extension, network settings and login item are removed. Your rules and history are kept."
            : "Its filter extension, network settings, login item, rules and history are removed."
        Self.show("eNGF was uninstalled", ([done] + notes).joined(separator: "\n\n"))
        if !keepingData { removePreferences() }
        NSApp.terminateFromTask()
    }

    private func failed(_ error: Error) async {
        log.error("deactivation failed: \(error.localizedDescription, privacy: .public)")
        let message = (error as? OSSystemExtensionError)?.code == .unsupportedParentBundleLocation
            ? "Open eNGF from the Applications folder and uninstall it from there."
            : "eNGF could not remove its filter extension (\(error.localizedDescription)). eNGF is still installed."
        Self.show("eNGF was not uninstalled", message)
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        do {
            _ = try await NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration)
        } catch {
            log.error("reopening failed: \(error.localizedDescription, privacy: .public)")
        }
        NSApp.terminateFromTask()
    }

    private static func show(_ title: String, _ message: String) {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        alert.addButton(withTitle: "OK")
        alert.runModal()
    }


    private static var extensionFolder: URL? {
        try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
            .appendingPathComponent(FilterIPC.extensionBundleID, isDirectory: true)
    }

    private nonisolated static func removeExtensionState(timeout: TimeInterval = 5) async {
        guard let name = NetworkExtensionBackend.machServiceName,
              let requirement = NetworkExtensionBackend.extensionCodeRequirement else { return }
        let connection = NSXPCConnection(machServiceName: name, options: [])
        connection.remoteObjectInterface = NSXPCInterface(with: FilterProviderXPC.self)
        connection.exportedInterface = NSXPCInterface(with: FilterAppXPC.self)
        connection.exportedObject = IgnoredEvents()
        connection.setCodeSigningRequirement(requirement)
        connection.resume()
        defer { connection.invalidate() }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let pending = OSAllocatedUnfairLock<CheckedContinuation<Void, Never>?>(initialState: continuation)
            let finish: @Sendable () -> Void = {
                pending.withLock { current in defer { current = nil }; return current }?.resume()
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout) { finish() }
            guard let provider = connection.remoteObjectProxyWithErrorHandler({ _ in finish() }) as? FilterProviderXPC
            else { finish(); return }
            provider.removeSavedState { _ in finish() }
        }
    }

    private nonisolated static func removeNetworkSettings(log: Logger) async {
        let dns = NEDNSProxyManager.shared()
        do {
            try await dns.loadFromPreferences()
            if dns.providerProtocol != nil { try await dns.removeFromPreferences() }
        } catch {
            log.notice("DNS proxy setting: \(error.localizedDescription, privacy: .public)")
        }
        do { try await SystemDNSSettings().remove() } catch {
            log.notice("system DNS setting: \(error.localizedDescription, privacy: .public)")
        }
        let filter = NEFilterManager.shared()
        do {
            try await filter.loadFromPreferences()
            if filter.providerConfiguration != nil { try await filter.removeFromPreferences() }
        } catch {
            log.notice("filter setting: \(error.localizedDescription, privacy: .public)")
        }
    }

    private func removePreferences() {
        let id = Bundle.main.bundleIdentifier ?? FilterIPC.appBundleID
        UserDefaults.standard.removePersistentDomain(forName: id)
        UserDefaults.standard.synchronize()
        guard let library = FileManager.default.urls(for: .libraryDirectory, in: .userDomainMask).first else { return }
        try? FileManager.default.removeItem(at: library.appendingPathComponent("Preferences/\(id).plist"))
    }

    private func removeUserFiles(keepingData: Bool) {
        let files = FileManager.default
        let id = Bundle.main.bundleIdentifier ?? FilterIPC.appBundleID
        if !keepingData {
            let data = Store.defaultURL().deletingLastPathComponent()
            if files.fileExists(atPath: data.path) {
                do { try files.trashItem(at: data, resultingItemURL: nil) } catch {
                    log.error("moving data to the Trash failed: \(error.localizedDescription, privacy: .public)")
                }
            }
        }
        guard let library = files.urls(for: .libraryDirectory, in: .userDomainMask).first else { return }
        let leftovers = [
            "Caches/\(id)", "Caches/\(id).sparkle", "HTTPStorages/\(id)", "HTTPStorages/\(id).binarycookies",
            "Saved Application State/\(id).savedState",
        ]
        for path in leftovers { try? files.removeItem(at: library.appendingPathComponent(path)) }
    }
}

private nonisolated final class IgnoredEvents: NSObject, FilterAppXPC {
    func deliver(events: Data) {}
}

private final class SystemExtensionDeactivation: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private let pending = OSAllocatedUnfairLock<CheckedContinuation<OSSystemExtensionRequest.Result, Error>?>(initialState: nil)

    func run() async throws -> OSSystemExtensionRequest.Result {
        do {
            return try await withCheckedThrowingContinuation { continuation in
                pending.withLock { $0 = continuation }
                let request = OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: FilterIPC.extensionBundleID,
                                                                           queue: .global())
                request.delegate = self
                OSSystemExtensionManager.shared.submitRequest(request)
            }
        } catch let error as OSSystemExtensionError where error.code == .extensionNotFound {
            return .completed
        }
    }

    private nonisolated func finish(_ outcome: Result<OSSystemExtensionRequest.Result, Error>) {
        pending.withLock { current in defer { current = nil }; return current }?.resume(with: outcome)
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        finish(.success(result))
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        finish(.failure(error))
    }
}
