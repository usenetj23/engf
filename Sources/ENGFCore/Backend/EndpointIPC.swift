import Foundation

public enum EndpointIPC {
    public static var extensionBundleID: String { FilterIPC.appBundleID + ".endpoint" }
    public static var extensionFileName: String { extensionBundleID + ".systemextension" }
    public static let maximumMessageSize = 1_000_000
    public static let maximumPathLength = CaptureProcess.maximumReportedLength
    public static let maximumIdentifierLength = CaptureProcess.maximumReportedLength
    public static var weakenRight: String { extensionBundleID + ".weaken-policy" }
    public static var weakenRightRule: [String: Any] {
        ["class": "user", "group": "admin", "authenticate-user": true, "allow-root": false, "session-owner": false,
         "shared": false, "timeout": 0, "version": 1]
    }
    public static let authorizationFormLength = 32

    public static func machServiceName(extensionInfo info: [String: Any]?) -> String? {
        (info?["NSEndpointSecurityMachServiceName"] as? String).flatMap { $0.isEmpty ? nil : $0 }
    }

    public static func machServiceName(besideFilter name: String) -> String? {
        let filter = FilterIPC.extensionBundleID + ".v"
        guard let range = name.range(of: filter, options: .backwards) else { return nil }
        return name.replacingCharacters(in: range, with: extensionBundleID + ".v")
    }

    public static func isEmbedded(in appURL: URL) -> Bool {
        let url = appURL.appendingPathComponent("Contents/Library/SystemExtensions/" + extensionFileName, isDirectory: true)
        return isEnabled(extensionInfo: Bundle(url: url)?.infoDictionary)
    }

    public static func isEnabled(extensionInfo info: [String: Any]?) -> Bool {
        (info?["ENGFEndpointEnabled"] as? String)?.uppercased() == "YES"
    }

    public static func peerRequirement(identifier: String, teamID: String) -> String { peerRequirement(identifiers: [identifier], teamID: teamID) }

    public static func peerRequirement(identifiers: [String], teamID: String) -> String {
        #if DEBUG
        let developerID = ""
        #else
        let developerID = " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        #endif
        let either = identifiers.map { "identifier \"\($0)\"" }.joined(separator: " or ")
        let names = identifiers.count == 1 ? either : "(\(either))"
        return "anchor apple generic\(developerID) and \(names) and certificate leaf[subject.OU] = \"\(teamID)\""
    }

    public static func isFilter(pid: Int32) -> Bool { isProgram(FilterIPC.extensionBundleID, pid: pid) }

    static func isProgram(_ identifier: String, pid: Int32) -> Bool { CodeSignature.claimedSigner(pid: pid, token: nil)?.identifier == identifier }

    public static func encode<T: Encodable>(_ value: T) -> Data? { FilterIPC.encode(value) }
    public static func decode<T: Decodable>(_ type: T.Type, from data: Data) -> T? {
        guard data.count <= maximumMessageSize else { return nil }
        return FilterIPC.decode(type, from: data)
    }

    public static func decodeEvents(_ data: Data) -> [CaptureAccessEvent]? {
        guard let events = decode([CaptureAccessEvent].self, from: data), events.count <= CaptureAccessEngine.queueCapacity,
              events.allSatisfy(isPlausible) else { return nil }
        return events
    }

    public static func decodeReports(_ data: Data) -> EndpointReports? {
        decode(EndpointReports.self, from: data).flatMap { $0.isPlausible ? $0 : nil }
    }

    public static func decodeProcesses(_ data: Data) -> ProcessNews? {
        decode(ProcessNews.self, from: data).flatMap { $0.isPlausible ? $0 : nil }
    }

    public static func batches(_ news: ProcessNews) -> [Data] {
        news.parts().compactMap { part in encode(part).flatMap { $0.count <= maximumMessageSize ? $0 : nil } }
    }

    public static func batches(_ reports: EndpointReports, limit: Int = maximumMessageSize) -> [Data] {
        guard !reports.isEmpty, let data = encode(reports) else { return [] }
        if data.count <= limit { return [data] }
        guard reports.count > 1 else { return [] }
        let kinds = reports.kinds
        if kinds.count > 1 { return kinds.flatMap { batches($0, limit: limit) } }
        return reports.halves.flatMap { batches($0, limit: limit) }
    }

    public static func decodeStatus(_ data: Data) -> EndpointStatus? { decode(EndpointStatus.self, from: data) }

    public static func decodeApplyAnswer(_ data: Data) -> EndpointApplyAnswer? { decode(EndpointApplyAnswer.self, from: data) }

    public static func batches(_ events: [CaptureAccessEvent], limit: Int = maximumMessageSize) -> [Data] {
        guard !events.isEmpty, let data = encode(events) else { return [] }
        if data.count <= limit { return [data] }
        guard events.count > 1 else { return [] }
        let half = events.count / 2
        return batches(Array(events[..<half]), limit: limit) + batches(Array(events[half...]), limit: limit)
    }

    static func isPlausible(_ event: CaptureAccessEvent) -> Bool { isPlausible(event.process) }

    static func isPlausible(_ p: CaptureProcess) -> Bool {
        guard isPlausible(path: p.path, signingID: p.signingID, teamID: p.teamID), (p.pid ?? 0) >= 0 else { return false }
        if case .other(let r) = p.responsibility { return isPlausible(path: r.path, signingID: r.signingID, teamID: r.teamID) }
        return true
    }

    private static func isPlausible(path: String, signingID: String?, teamID: String?) -> Bool {
        !path.isEmpty && path.utf8.count <= maximumPathLength
            && (signingID?.utf8.count ?? 0) <= maximumIdentifierLength
            && (teamID?.utf8.count ?? 0) <= maximumIdentifierLength
    }
}

public enum EndpointClientState: String, Sendable, Codable, Hashable {
    case starting
    case running
    case needsFullDiskAccess
    case notEntitled
    case notPrivileged
    case tooManyClients
    case failed

    public init(newClientResult raw: UInt32) {
        switch raw {
        case 0: self = .running
        case 3: self = .notEntitled
        case 4: self = .needsFullDiskAccess
        case 5: self = .notPrivileged
        case 6: self = .tooManyClients
        default: self = .failed
        }
    }

    public var isRetryable: Bool { self == .needsFullDiskAccess || self == .tooManyClients || self == .failed }
}

public struct EndpointCapabilities: Sendable, Codable, Hashable {
    public var capture: EndpointClientState?
    public var protection: EndpointClientState?
    public var notices: EndpointClientState?
    public var processes: EndpointClientState?
    public var secrets: EndpointClientState?
    public var canaries: EndpointClientState?
    public var autostart: EndpointClientState?
    public var launches: EndpointClientState?
    public var telling: EndpointClientState?
    public var encryption: EndpointClientState?
    public var envFiles: EndpointClientState?
    public var missesEnvFiles: Bool?

    public init(capture: EndpointClientState? = nil, protection: EndpointClientState? = nil, notices: EndpointClientState? = nil,
                processes: EndpointClientState? = nil, secrets: EndpointClientState? = nil, canaries: EndpointClientState? = nil,
                autostart: EndpointClientState? = nil, launches: EndpointClientState? = nil, telling: EndpointClientState? = nil,
                encryption: EndpointClientState? = nil, envFiles: EndpointClientState? = nil, missesEnvFiles: Bool? = nil) {
        self.capture = capture; self.protection = protection; self.notices = notices; self.processes = processes; self.secrets = secrets
        self.canaries = canaries; self.autostart = autostart; self.launches = launches; self.telling = telling; self.encryption = encryption
        self.envFiles = envFiles; self.missesEnvFiles = missesEnvFiles
    }

    private var wanted: [EndpointClientState] { [capture, protection, notices, processes, secrets, canaries, autostart, launches, telling, encryption, envFiles].compactMap(\.self) }

    public var overall: EndpointClientState {
        wanted.contains(.running) ? .running : wanted.first ?? .starting
    }

    public var canRetry: Bool { wanted.contains(where: \.isRetryable) }
}

public struct EndpointStatus: Sendable, Codable, Hashable {
    public var client: EndpointClientState
    public var capabilities: EndpointCapabilities
    public var droppedEvents: Int
    public var lostEvents: Int
    public var policy: CaptureAccessConfig?
    public var connectedElsewhere: Bool
    public var paused: [EncryptionEvent]

    public init(client: EndpointClientState, capabilities: EndpointCapabilities = EndpointCapabilities(), droppedEvents: Int = 0,
                lostEvents: Int = 0, policy: CaptureAccessConfig? = nil,
                connectedElsewhere: Bool = false, paused: [EncryptionEvent] = []) {
        self.client = client; self.capabilities = capabilities; self.droppedEvents = droppedEvents; self.lostEvents = lostEvents; self.policy = policy
        self.connectedElsewhere = connectedElsewhere; self.paused = paused
    }

    enum CodingKeys: String, CodingKey { case client, capabilities, droppedEvents, lostEvents, policy, connectedElsewhere, paused }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        client = try c.decode(EndpointClientState.self, forKey: .client)
        capabilities = try c.decodeIfPresent(EndpointCapabilities.self, forKey: .capabilities) ?? EndpointCapabilities()
        droppedEvents = try c.decode(Int.self, forKey: .droppedEvents)
        lostEvents = max(0, try c.decodeIfPresent(Int.self, forKey: .lostEvents) ?? 0)
        policy = try c.decodeIfPresent(CaptureAccessConfig.self, forKey: .policy)
        connectedElsewhere = try c.decodeIfPresent(Bool.self, forKey: .connectedElsewhere) ?? false
        paused = (try c.decodeIfPresent([EncryptionEvent].self, forKey: .paused) ?? []).filter { $0.isPlausible && $0.isPaused }
    }
}

public struct EndpointApplyAnswer: Sendable, Codable, Hashable {
    public var result: EndpointApplyResult
    public var policy: CaptureAccessConfig?
    public var capabilities: EndpointCapabilities?

    public init(result: EndpointApplyResult, policy: CaptureAccessConfig?, capabilities: EndpointCapabilities? = nil) {
        self.result = result; self.policy = policy; self.capabilities = capabilities
    }
}

public enum EndpointApplyResult: String, Sendable, Codable, Hashable {
    case accepted
    case malformed
    case notAuthorized
    case notSaved

    public var reason: String? {
        switch self {
        case .accepted: nil
        case .malformed: tr("the policy was not valid")
        case .notAuthorized: tr("the change was not approved by an administrator")
        case .notSaved: tr("the policy could not be saved")
        }
    }
}

@objc public protocol EndpointProviderXPC {
    func register(reply: @escaping @Sendable (Data) -> Void)
    func apply(policy: Data, authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    func followProcesses()
}

@objc public protocol EndpointAppXPC {
    func deliver(events: Data)
    func deliver(reports: Data)
    func deliver(processes: Data)
}
