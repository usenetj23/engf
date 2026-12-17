import ENGFRust
import os

public enum OuiPrefix {
    public static var entryCount: Int { engf_oui_built_in_count() }

    private static let textRoom = 41

    public static func canonicalMAC(_ mac: String) -> String? {
        var mac = mac
        return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: textRoom) { out in
            out.initialize(repeating: 0)
            let length = mac.withUTF8 { engf_oui_canonical($0.baseAddress, $0.count, out.baseAddress, out.count) }
            return length > 0 ? String(decoding: out[..<length], as: UTF8.self) : nil
        }
    }

    public static func prefix(ofMAC mac: String) -> String? {
        canonicalMAC(mac).map { String($0.filter { $0 != ":" }.prefix(6)) }
    }

    public static func vendor(forMAC mac: String) -> String? {
        registry.withLock { $0 }.vendor(forMAC: mac)
    }

    private static let registry = OSAllocatedUnfairLock(initialState: OuiRegistry(""))

    public static func useRegistry(_ text: String) {
        let loaded = OuiRegistry(text)
        registry.withLock { $0 = loaded }
    }

    public static func isLocallyAdministered(_ mac: String) -> Bool {
        var mac = mac
        return mac.withUTF8 { engf_oui_is_local($0.baseAddress, $0.count) }
    }
}

final class OuiRegistry: @unchecked Sendable {
    private let registry: OpaquePointer
    private static let nameRoom = 128

    init(_ text: String) {
        var text = text
        registry = text.withUTF8 { engf_oui_registry_new($0.baseAddress, $0.count) }
    }

    deinit { engf_oui_registry_free(registry) }

    func vendor(forMAC mac: String) -> String? {
        var mac = mac
        func read(_ room: Int) -> (length: Int, name: String) {
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: room) { out in
                out.initialize(repeating: 0)
                let length = mac.withUTF8 { engf_oui_maker(registry, $0.baseAddress, $0.count, out.baseAddress, room) }
                return (length, String(decoding: out[..<min(length, room)], as: UTF8.self))
            }
        }
        var (length, name) = read(Self.nameRoom)
        if length > Self.nameRoom { (length, name) = read(length) }
        return length > 0 ? name : nil
    }
}
