import ENGFRust
import Foundation

public struct ManagementPolicy: Equatable, Sendable {
    public static let payloadType = "io.github.usenetj23.engf.app.policy"
    private static let maximumBytes = 1_048_576
    private static let keys: Set<String> = ["BlocklistURLs", "DefaultMode", "AutoLockdownOnCritical", "DNSBlockedSuffixes"]
    private static let bounds = PropertyListBounds(values: 100_000, bytes: maximumBytes, depth: 2)

    public var blocklistURLs: [String]
    public var defaultMode: OperatingMode?
    public var lockdownOnCritical: Bool
    public var dnsBlockedSuffixes: [String]

    public init(blocklistURLs: [String] = [], defaultMode: OperatingMode? = nil, lockdownOnCritical: Bool = false,
                dnsBlockedSuffixes: [String] = []) {
        self.blocklistURLs = blocklistURLs; self.defaultMode = defaultMode
        self.lockdownOnCritical = lockdownOnCritical; self.dnsBlockedSuffixes = dnsBlockedSuffixes
    }

    public static func stricter(_ mode: OperatingMode, than other: OperatingMode) -> Bool {
        func number(_ mode: OperatingMode) -> UInt8 {
            switch mode {
            case .alert: 0
            case .silentAllow: 1
            case .silentDeny: 2
            }
        }
        return engf_mode_is_stricter(number(mode), number(other))
    }

    public func profile() throws -> Data {
        var payload: [String: Any] = [
            "PayloadType": Self.payloadType, "PayloadVersion": 1, "PayloadIdentifier": "io.github.usenetj23.engf.app.policy.settings",
            "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "eNGF policy",
            "BlocklistURLs": blocklistURLs, "AutoLockdownOnCritical": lockdownOnCritical, "DNSBlockedSuffixes": dnsBlockedSuffixes,
        ]
        if let defaultMode { payload["DefaultMode"] = defaultMode.rawValue }
        let root: [String: Any] = [
            "PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "io.github.usenetj23.engf.app.policy",
            "PayloadUUID": UUID().uuidString, "PayloadDisplayName": "eNGF policy", "PayloadContent": [payload],
        ]
        return try PropertyListSerialization.data(fromPropertyList: root, format: .xml, options: 0)
    }

    public static func read(_ data: Data) throws -> (policy: ManagementPolicy, ignored: [String]) {
        guard data.count <= maximumBytes,
              let root = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let payload = (root["PayloadContent"] as? NSArray)?.first(where: { ($0 as? NSDictionary)?["PayloadType"] as? String == payloadType }) as? [String: Any]
        else { throw CocoaError(.propertyListReadCorrupt) }
        var left = bounds
        var known: [String: Any] = [:]
        for (key, value) in payload.sorted(by: { $0.key < $1.key }) {
            known[key] = NSNull()
            guard keys.contains(key), let rest = left.after(value), JSONSerialization.isValidJSONObject([value]) else { continue }
            (known[key], left) = (value, rest)
        }
        let json = Array(try JSONSerialization.data(withJSONObject: known, options: .sortedKeys))
        var reader = WireReader(json.withUnsafeBufferPointer { bytes in WireReader.filled { engf_policy_read(bytes.baseAddress, bytes.count, $0, $1) } })
        guard let lists = reader.texts(), let mode = OperatingMode.managed(&reader), let locksDown = reader.flag(), let names = reader.texts(),
              let ignored = reader.texts(), reader.isAtEnd else { throw CocoaError(.propertyListReadCorrupt) }
        return (ManagementPolicy(blocklistURLs: lists, defaultMode: mode, lockdownOnCritical: locksDown, dnsBlockedSuffixes: names), ignored)
    }
}
