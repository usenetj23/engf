import Foundation

public struct ConfigurationFault: Error, Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable {
        case rejected
        case restoredPrevious
        case unusableSaved
        case notSaved
        case blocklistsMissing
        case blocklistsUnsaved
        case managedRefused
    }

    public var kind: Kind
    public var reason: String
    public var digest: String
    public var at: Date

    public init(kind: Kind, reason: String, digest: String = "", at: Date = Date()) {
        self.kind = kind; self.reason = reason; self.digest = digest; self.at = at
    }

    public var summary: String {
        switch kind {
        case .rejected: "Rules not applied, the previous rules stay in force: \(reason)"
        case .restoredPrevious: "Saved rules could not be read, the previous copy is in force: \(reason)"
        case .unusableSaved: "Saved rules could not be read and there is no usable copy: \(reason)"
        case .notSaved: "Rules applied but not saved, they would not survive a restart: \(reason)"
        case .blocklistsMissing: "Blocklists missing in the filter: \(reason)"
        case .blocklistsUnsaved: "Blocklists not saved by the filter: \(reason)"
        case .managedRefused: "Managed settings refused, the last valid ones stay in force: \(reason)"
        }
    }
}

public enum ConfigurationGate {
    public struct Prepared: Sendable {
        public let engine: RuleEngine
        public let inspection: InspectionEngine?
    }

    public static func decode(_ data: Data, maximumBytes: Int = ConfigurationUpdate.maximumBytes,
                              now: Date = Date()) -> Result<ConfigurationUpdate, ConfigurationFault> {
        let digest = ConfigurationWatch.digest(of: data)
        guard data.count <= maximumBytes else {
            return .failure(.init(kind: .rejected, reason: "the update is larger than \(maximumBytes / 1_048_576) MB", digest: digest, at: now))
        }
        guard let update = FilterIPC.decode(ConfigurationUpdate.self, from: data) else {
            return .failure(.init(kind: .rejected, reason: "the update cannot be decoded", digest: digest, at: now))
        }
        let problems = ConfigurationValidator.problems(in: update)
        guard problems.isEmpty else {
            return .failure(.init(kind: .rejected, reason: describe(problems), digest: digest, at: now))
        }
        return .success(update)
    }

    public static func prepare(_ configuration: FilterConfiguration, trustingVPN: Bool, activeKinds: Set<NetworkInterface.Kind>?,
                               trustingExit: Bool = true, trustingProfile: Bool = true, managed: ManagedSettings? = nil,
                               replacing previous: RuleEngine?, inspectionInForce: InspectionSettings,
                               countryLookup: (@Sendable (String) -> String?)? = nil,
                               validating: Bool = true, digest: String = "", now: Date = Date()) -> Result<Prepared, ConfigurationFault> {
        let problems = validating ? ConfigurationValidator.problems(in: configuration) : []
        guard problems.isEmpty else {
            return .failure(.init(kind: .rejected, reason: describe(problems), digest: digest, at: now))
        }
        var inForce = ManagedSettings.applying(managed, to: configuration.inForce(vpnCarriesTraffic: trustingVPN, trustingProfile: trustingProfile))
        inForce.activeInterfaceKinds = activeKinds
        if !trustingExit { inForce.exitCountries = [:] }
        let engine = RuleEngine(inForce, reusing: previous, countryLookup: countryLookup)
        let wanted = configuration.inspection.bounded()
        return .success(Prepared(engine: engine, inspection: inspectionInForce == wanted ? nil : InspectionEngine(wanted)))
    }

    public static func trustsExit(_ configuration: FilterConfiguration, fromApp: Bool, networkChangedAt: Date?) -> Bool {
        guard fromApp, let read = configuration.exitReadAt else { return false }
        return networkChangedAt.map { read > $0 } ?? true
    }

    public static func trustsProfile(_ configuration: FilterConfiguration, currentNetwork: String) -> Bool {
        guard configuration.unknownNetworkProfile != nil else { return true }
        return configuration.profileNetwork == currentNetwork && NetworkFingerprint.identifies(currentNetwork)
    }

    static func describe(_ problems: [String]) -> String {
        let shown = problems.prefix(ConfigurationValidator.Limit.reported).joined(separator: "; ")
        let more = problems.count - ConfigurationValidator.Limit.reported
        return more > 0 ? "\(shown); and \(more) more" : shown
    }
}

public enum SavedConfiguration {
    case none
    case ready(FilterConfiguration)
    case keyUnavailable
    case damaged(reason: String)

    public static func read(_ data: Data, maximumBytes: Int = ConfigurationUpdate.maximumBytes) -> SavedConfiguration {
        guard data.count <= maximumBytes else { return .damaged(reason: "the saved file is too large") }
        guard let configuration = FilterIPC.decode(FilterConfiguration.self, from: data) else { return .damaged(reason: "the saved file cannot be decoded") }
        return .ready(configuration)
    }

    public static func resolve(main: SavedConfiguration, previous: @autoclosure () -> SavedConfiguration,
                               now: Date = Date()) -> (saved: SavedConfiguration, fault: ConfigurationFault?) {
        guard case .damaged(let why) = main else { return (main, nil) }
        let copy = previous()
        switch copy {
        case .ready: return (copy, ConfigurationFault(kind: .restoredPrevious, reason: why, at: now))
        case .keyUnavailable: return (copy, nil)
        case .none, .damaged: return (.none, ConfigurationFault(kind: .unusableSaved, reason: why, at: now))
        }
    }
}
