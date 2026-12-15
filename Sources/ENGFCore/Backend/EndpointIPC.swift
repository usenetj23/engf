import Foundation

public enum EndpointIPC {
    public static var extensionBundleID: String { FilterIPC.appBundleID + ".endpoint" }
    public static var extensionFileName: String { extensionBundleID + ".systemextension" }

    public static func machServiceName(extensionInfo info: [String: Any]?) -> String? {
        (info?["NSEndpointSecurityMachServiceName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    public static func isEmbedded(in appURL: URL) -> Bool {
        let url = appURL.appendingPathComponent("Contents/Library/SystemExtensions/" + extensionFileName, isDirectory: true)
        return FileManager.default.fileExists(atPath: url.path)
    }

    public static func encode<T: Encodable>(_ value: T) -> Data? { FilterIPC.encode(value) }
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) -> T? { FilterIPC.decode(type, from: data) }
}

@objc public protocol EndpointProviderXPC {
    func register(reply: @escaping @Sendable (Bool) -> Void)
    func apply(policy: Data, reply: @escaping @Sendable (Bool) -> Void)
}

@objc public protocol EndpointAppXPC {
    func deliver(events: Data)
}
