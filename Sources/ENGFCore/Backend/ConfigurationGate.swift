import Foundation

public struct ConfigurationFault: Error, Sendable, Codable, Hashable {
    public enum Kind: String, Sendable, Codable, Hashable {
        case rejected
        case rejectedFirst
        case onlyEssentials
        case restoredPrevious
        case unusableSaved
        case keyUnavailable
        case keyLate
        case notSaved
        case blocklistsMissing
        case blocklistsUnsaved
        case managedRefused

        public var isRefusal: Bool { [.rejected, .rejectedFirst, .onlyEssentials, .unusableSaved, .keyUnavailable].contains(self) }
    }

    public var kind: Kind
    public var reason: String
    public var digest: String
    public var at: Date

    public init(kind: Kind, reason: String, digest: String = "", at: Date = Date()) {
        self.kind = kind; self.reason = reason; self.digest = digest; self.at = at
    }

    public var summary: String {
        let shownReason = reason.components(separatedBy: "; ").map(shown).joined(separator: "; ")
        return switch kind {
        case .rejected: tr("Rules not applied, the previous rules stay in force: \(shownReason)")
        case .rejectedFirst: tr("Rules not applied, and there are none from before: \(shownReason)")
        case .onlyEssentials: tr("No rules are in force. While the filter blocks, only what the Mac needs goes through: \(shownReason)")
        case .keyUnavailable: tr("Saved rules are not in force yet. While the filter blocks, only what the Mac needs goes through: \(shownReason)")
        case .keyLate: tr("Saved rules came into force late. Until then, while the filter blocked, only what the Mac needs went through: \(shownReason)")
        case .restoredPrevious: tr("Saved rules could not be read, the previous copy is in force: \(shownReason)")
        case .unusableSaved: tr("Saved rules could not be read and there is no usable copy. While the filter blocks, only what the Mac needs goes through: \(shownReason)")
        case .notSaved: tr("Rules applied but not saved, they would not survive a restart: \(shownReason)")
        case .blocklistsMissing: tr("Blocklists missing in the filter: \(shownReason)")
        case .blocklistsUnsaved: tr("Blocklists not saved by the filter: \(shownReason)")
        case .managedRefused: tr("Managed settings refused, the last valid ones stay in force: \(shownReason)")
        }
    }
}

public enum ConfigurationGate {
    public struct Prepared: Sendable {
        public let engine: RuleEngine
        public let inspection: InspectionEngine?
    }

    public static func decode(_ data: Data, maximumBytes: Int = ConfigurationUpdate.maximumBytes,
                              now: Date = Date()) -> Result<TakenUpdate, ConfigurationFault> {
        func refused(_ reason: String) -> Result<TakenUpdate, ConfigurationFault> {
            .failure(.init(kind: .rejected, reason: reason, digest: ConfigurationWatch.digest(of: data), at: now))
        }
        guard data.count <= maximumBytes else { return refused(stored("the update is larger than \(maximumBytes / 1_048_576) MB")) }
        guard let reading = try? FilterReading(data, isSaved: false), var configuration = FilterIPC.decode(Outline.self, from: data)?.configuration else {
            return refused(stored("the update cannot be decoded"))
        }
        reading.holdBackUnknown(in: &configuration)
        let isTaken = reading.check() == .taken, own = ConfigurationValidator.problems(in: configuration)
        if isTaken, own.isEmpty { return .success(TakenUpdate(configuration: configuration, reading: reading)) }
        let problems = own + (reading.foundProblems ?? []).compactMap(ConfigurationValidator.updateProblem)
        return refused(problems.isEmpty ? stored("the filter cannot read the rules") : describe(problems))
    }

    private struct Outline: Decodable { let configuration: FilterConfiguration }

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
        let wanted = configuration.inspection.bounded()
        return usable(RuleEngine(inForce, reusing: previous, countryLookup: countryLookup), digest: digest, now: now).map { engine in
            Prepared(engine: engine, inspection: inspectionInForce == wanted ? nil : InspectionEngine(wanted))
        }
    }

    static func usable(_ engine: RuleEngine, digest: String, now: Date) -> Result<RuleEngine, ConfigurationFault> {
        engine.isRefused ? .failure(.init(kind: .onlyEssentials, reason: stored("the filter cannot read the rules"), digest: digest, at: now)) : .success(engine)
    }

    public static func firstUsable(_ saved: FilterConfiguration, previous: () -> FilterConfiguration?,
                                   build: (FilterConfiguration) -> Result<Prepared, ConfigurationFault>)
        -> (configuration: FilterConfiguration, built: Result<Prepared, ConfigurationFault>, restored: ConfigurationFault?) {
        let built = build(saved)
        guard case .failure(let fault) = built, let copy = previous().map({ SavedSwitches(saved).tightening($0, at: fault.at) }), case .success(let prepared) = build(copy) else { return (saved, built, nil) }
        return (copy, .success(prepared), ConfigurationFault(kind: .restoredPrevious, reason: fault.reason, at: fault.at))
    }

    public static func trustsProfile(_ configuration: FilterConfiguration, currentNetwork: String) -> Bool {
        guard configuration.unknownNetworkProfile != nil else { return true }
        return configuration.profileNetwork == currentNetwork && NetworkFingerprint.identifies(currentNetwork)
    }

    static func describe(_ problems: [String]) -> String {
        let listed = problems.prefix(ConfigurationValidator.Limit.reported).joined(separator: "; ")
        let more = problems.count - ConfigurationValidator.Limit.reported
        return more > 0 ? listed + "; " + stored("and \(more) more") : listed
    }
}
