import Foundation
import ENGFCore

nonisolated enum EmbeddedFilter {
    static let bundleURL = Bundle.main.bundleURL
        .appending(path: "Contents/Library/SystemExtensions/\(FilterIPC.extensionBundleID).systemextension")

    static var isEmbedded: Bool { FileManager.default.fileExists(atPath: bundleURL.path) }

    static let serviceName: String? = FilterIPC.machServiceName(extensionInfo: Bundle(url: bundleURL)?.infoDictionary)

    static var peerRequirement: String? {
        OwnSignature.teamID.map { teamID in "anchor apple generic and identifier \"\(FilterIPC.extensionBundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\"" }
    }

    static var cannotInstall: String? {
        if !isEmbedded { return "The filter extension is not part of this build" }
        if OwnSignature.teamID == nil { return "This build is not signed by a developer team" }
        return nil
    }

    static func connection(receiver: FilterAppXPC) -> NSXPCConnection? {
        guard let serviceName, let peerRequirement else { return nil }
        let link = NSXPCConnection(machServiceName: serviceName, options: [])
        link.remoteObjectInterface = NSXPCInterface(with: FilterProviderXPC.self)
        link.exportedInterface = NSXPCInterface(with: FilterAppXPC.self)
        link.exportedObject = receiver
        link.setCodeSigningRequirement(peerRequirement)
        return link
    }
}
