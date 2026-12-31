import Foundation

public enum FilterIPC {
    public static let bundleIdentifierInfoKey = "ENGFAppBundleIdentifier"
    static let defaultAppBundleID = "io.github.usenetj23.engf.app"

    public static let appBundleID: String =
        (Bundle.main.object(forInfoDictionaryKey: bundleIdentifierInfoKey) as? String).flatMap { $0.isEmpty ? nil : $0 }
            ?? defaultAppBundleID
    public static var extensionBundleID: String { appBundleID + ".filter" }

    public static func machServiceName(extensionInfo info: [String: Any]?) -> String? {
        ((info?["NetworkExtension"] as? [String: Any])?["NEMachServiceName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    public enum Event: Sendable, Codable {
        case opened(Connection)
        case traffic(id: String, bytesSent: UInt64, bytesReceived: UInt64, at: Date)
        case closed(id: String, at: Date)
        case sample(app: AppIdentity, bytesIn: UInt64, bytesOut: UInt64, at: Date)
        case appSample(appID: String, bytesIn: UInt64, bytesOut: UInt64, at: Date)
        case alert(PendingAlert)
        case alertClosed(id: UUID)
        case dnsCommand(DNSCommandAnswer)
        case inspected(InspectionReport)
        case routed(id: String, outcome: RouteOutcome)
        case configurationFault(ConfigurationFault)
        case configurationReverted(RevertNotice)
        case suspect(SuspectConnection)
    }

    public static func encode<T: Encodable>(_ value: T) -> Data? { try? JSONEncoder().encode(value) }
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) -> T? { try? JSONDecoder().decode(type, from: data) }
}

@objc public protocol FilterProviderXPC {
    func register(reply: @escaping @Sendable (Bool) -> Void)
    func apply(configuration: Data, reply: @escaping @Sendable (Bool) -> Void)
    func setEnabled(_ enabled: Bool, reply: @escaping @Sendable (Bool) -> Void)
    func countryDatabaseEpoch(reply: @escaping @Sendable (Double) -> Void)
    func updateCountryDatabase(_ data: Data, reply: @escaping @Sendable (Bool) -> Void)
    func updateDNSProxy(_ data: Data, reply: @escaping @Sendable (Bool) -> Void)
    func removeSavedState(reply: @escaping @Sendable (Bool) -> Void)
    func configurationDigest(reply: @escaping @Sendable (String) -> Void)
    func resolve(alertID: String, allow: Bool, origin: String)
    func managedSettings(reply: @escaping @Sendable (Data) -> Void)
    func neighbours(reply: @escaping @Sendable (Data) -> Void)
    func dnsLog(reply: @escaping @Sendable (Data) -> Void)
    func clearDNSLog(reply: @escaping @Sendable (Bool) -> Void)
    func discoverLayer2(reply: @escaping @Sendable (Data) -> Void)
    func evidence(for request: Data, reply: @escaping @Sendable (Data) -> Void)
}

@objc public protocol FilterAppXPC {
    func deliver(events: Data)
}
