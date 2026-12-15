import Foundation

public struct InternetAccessPolicySet: Sendable, Equatable {
    public struct Component: Sendable, Equatable {
        public var name: String
        public var relativePath: String
        public var policy: InternetAccessPolicy
    }

    static let componentFolders: [(folder: String, extensions: Set<String>, resources: String)] = [
        ("Contents/XPCServices", ["xpc"], "Contents/Resources"),
        ("Contents/Library/LoginItems", ["app"], "Contents/Resources"),
        ("Contents/Helpers", ["app", "xpc"], "Contents/Resources"),
        ("Contents/Frameworks", ["framework"], "Resources"),
    ]
    public static let maxComponents = 100

    public var app: InternetAccessPolicy?
    public var components: [Component]

    public init(app: InternetAccessPolicy? = nil, components: [Component] = []) {
        self.app = app; self.components = components
    }

    public var isEmpty: Bool { app == nil && components.isEmpty }

    public func component(forExecutable path: String, in bundle: URL) -> Component? {
        components.filter { path.hasPrefix(bundle.path + "/" + $0.relativePath + "/") }.max { $0.relativePath.count < $1.relativePath.count }
    }

    public func entry(forExecutable executable: String, in bundle: URL, host: String?, ip: String, port: UInt16,
                      transport: TransportProtocol, incoming: Bool) -> InternetAccessPolicy.Connection? {
        let own = component(forExecutable: executable, in: bundle)?.policy
        return [own, app].compactMap { $0 }.lazy
            .compactMap { $0.entry(host: host, ip: ip, port: port, transport: transport, incoming: incoming) }.first
    }
}
