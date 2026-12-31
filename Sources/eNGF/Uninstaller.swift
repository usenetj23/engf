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
        if EmbeddedFilter.isEmbedded, EmbeddedFilter.peerRequirement != nil {
            await Self.removeExtensionState()
            if let folder = Self.extensionFolder, FileManager.default.fileExists(atPath: folder.path) {
                notes.append(String(localized: "The filter’s saved rules are still in /Library/Application Support/\(FilterIPC.extensionBundleID). Only an administrator can delete that folder."))
            }
            do {
                if try await Self.removeExtension() == .willCompleteAfterReboot {
                    notes.append(String(localized: "Restart your Mac to finish removing the filter extension."))
                }
            } catch {
                await failed(error)
                return
            }
            await Self.removeNetworkSettings(log: log)
        }
        notes += await Self.removeEndpointExtension(log: log)
        notes += await model.removeSystemChanges(keepingData: keepingData)
        do { try await SMAppService.mainApp.unregister() } catch { log.notice("login item: \(error.localizedDescription, privacy: .public)") }
        removeUserFiles(keepingData: keepingData)
        let app = Bundle.main.bundleURL
        do {
            _ = try await NSWorkspace.shared.recycle([app])
        } catch {
            log.error("moving the app to the Trash failed: \(error.localizedDescription, privacy: .public)")
            notes.append(String(localized: "Drag eNGF from \(app.deletingLastPathComponent().path) to the Trash."))
        }
        let done = keepingData
            ? String(localized: "Its filter extension, network settings and login item are removed. Your rules and history are kept.")
            : String(localized: "Its filter extension, network settings, login item, rules and history are removed.")
        Self.show(String(localized: "eNGF was uninstalled"), ([done] + notes).joined(separator: "\n\n"))
        if !keepingData { removePreferences() }
        NSApp.terminateFromTask()
    }

    private func failed(_ error: Error) async {
        log.error("deactivation failed: \(error.localizedDescription, privacy: .public)")
        let message = (error as? OSSystemExtensionError)?.code == .unsupportedParentBundleLocation
            ? String(localized: "Open eNGF from the Applications folder and uninstall it from there.")
            : String(localized: "eNGF could not remove its filter extension (\(error.localizedDescription)). eNGF is still installed.")
        Self.show(String(localized: "eNGF was not uninstalled"), message)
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
        alert.addButton(withTitle: String(localized: "OK"))
        alert.runVisibly()
    }


    private static var extensionFolder: URL? {
        try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
            .appendingPathComponent(FilterIPC.extensionBundleID, isDirectory: true)
    }

    private nonisolated static func removeExtensionState(timeout: TimeInterval = 5) async {
        guard let connection = EmbeddedFilter.connection(receiver: IgnoredEvents()) else { return }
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
            provider.register { _ in }
            provider.removeSavedState { _ in finish() }
        }
    }

    private nonisolated static func removeExtension() async throws -> OSSystemExtensionRequest.Result {
        do { return try await ExtensionRequest.remove() } catch let error as OSSystemExtensionError where error.code == .extensionNotFound {
            return .completed
        }
    }

    private nonisolated static func removeEndpointExtension(log: Logger) async -> [String] {
        guard EndpointExtension.isEmbedded, EndpointExtension.peerRequirement != nil else { return [] }
        var notes: [String] = []
        do {
            if try await ExtensionRequest.remove(identifier: EndpointIPC.extensionBundleID) == .willCompleteAfterReboot {
                notes.append(String(localized: "Restart your Mac to finish removing the Endpoint Security extension."))
            }
        } catch let error as OSSystemExtensionError where error.code == .extensionNotFound {
            return []
        } catch {
            log.error("endpoint deactivation failed: \(error.localizedDescription, privacy: .public)")
            notes.append(String(localized: "The Endpoint Security extension was not removed (\(error.localizedDescription))."))
        }
        let folder = try? FileManager.default.url(for: .applicationSupportDirectory, in: .localDomainMask, appropriateFor: nil, create: false)
            .appendingPathComponent(EndpointIPC.extensionBundleID, isDirectory: true)
        if let folder, FileManager.default.fileExists(atPath: folder.path) {
            notes.append(String(localized: "The capture policy is still in /Library/Application Support/\(EndpointIPC.extensionBundleID). Only an administrator can delete that folder."))
        }
        return notes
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
