import Foundation
import Security
import SystemExtensions
import ENGFCore

enum SelfCheck {
    static func inputs() async -> SelfIntegrity.Inputs {
        let app = Bundle.main.bundleURL
        let embedded = embeddedFilter(in: app)
        let appInfo = describe(app)
        let filterInfo = embedded.map(describe)
        let running = embedded == nil ? nil : await InstalledFilterVersion.read()
        return SelfIntegrity.Inputs(
            appTeamID: appInfo.team, app: appInfo.signature,
            filter: filterInfo?.signature, filterTeamID: filterInfo?.team,
            runningFilterVersion: running, appVersion: version(of: Bundle.main),
            embeddedFilterVersion: embedded.flatMap { Bundle(url: $0) }.map(version))
    }

    static func version(of bundle: Bundle) -> String {
        let short = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "?"
        let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "?"
        return "\(short) (\(build))"
    }

    private static func embeddedFilter(in app: URL) -> URL? {
        let folder = app.appendingPathComponent("Contents/Library/SystemExtensions", isDirectory: true)
        let items = (try? FileManager.default.contentsOfDirectory(at: folder, includingPropertiesForKeys: nil)) ?? []
        return items.first { $0.lastPathComponent == FilterIPC.extensionBundleID + ".systemextension" }
            ?? items.first { $0.pathExtension == "systemextension" }
    }

    private static func describe(_ url: URL) -> (signature: SelfIntegrity.Signature, team: String?) {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            return (.invalid("code not readable"), nil)
        }
        var info: CFDictionary?
        _ = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
        var requirement: SecRequirement?
        guard SecCodeCopyDesignatedRequirement(code, [], &requirement) == errSecSuccess, let requirement else {
            return (.invalid("no designated requirement"), team)
        }
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate)
        let status = SecStaticCodeCheckValidity(code, flags, requirement)
        return status == errSecSuccess ? (.valid, team) : (.invalid("OSStatus \(status)"), team)
    }
}

private final class InstalledFilterVersion: NSObject, OSSystemExtensionRequestDelegate, @unchecked Sendable {
    private nonisolated let lock = NSLock()
    private nonisolated(unsafe) var continuation: CheckedContinuation<String?, Never>?

    static func read() async -> String? {
        let reader = InstalledFilterVersion()
        return await reader.run()
    }

    private func run() async -> String? {
        await withCheckedContinuation { (continuation: CheckedContinuation<String?, Never>) in
            lock.lock(); self.continuation = continuation; lock.unlock()
            let queue = DispatchQueue(label: "engf.selfcheck")
            let request = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: FilterIPC.extensionBundleID, queue: queue)
            request.delegate = self
            OSSystemExtensionManager.shared.submitRequest(request)
            queue.asyncAfter(deadline: .now() + 15) { [self] in finish(nil) }
        }
    }

    private nonisolated func finish(_ version: String?) {
        lock.lock(); let pending = continuation; continuation = nil; lock.unlock()
        pending?.resume(returning: version)
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }

    nonisolated func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {}

    nonisolated func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        let running = properties.first { $0.isEnabled && !$0.isUninstalling }
        finish(running.map { "\($0.bundleShortVersion) (\($0.bundleVersion))" })
    }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) { finish(nil) }

    nonisolated func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) { finish(nil) }
}
