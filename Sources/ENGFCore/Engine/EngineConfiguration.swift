import Foundation

extension RuleEngine {
    public struct Configuration: Sendable, Codable {
        public var rules: [Rule] = []
        public var groups: [RuleGroup] = []
        public var blocklists: [Blocklist] = []
        public var appGroups: [AppGroup] = []
        public var profile: Profile?
        public var mode: OperatingMode = .alert
        public var filterEnabled: Bool = true
        public var allowIncomingFromLocalNetwork: Bool = true
        public var pause: FilterPause?
        public var lockdown: Bool = false
        public var monitorOnly: Bool = false
        public var order: [UUID]?
        public var hostGroups: [HostGroup] = []
        public var portGroups: [PortGroup] = []
        public var alertTimeout: Int = 120
        public var allowUnanswered: Bool = false
        public var deniesWithoutApp = false
        public var readServerNames: Bool = false
        public var blocklistsFollowAliases = false
        public var countsUnknownCountries = false
        public var schedules: [Schedule] = []
        public var listSchedules: [UUID: UUID] = [:]
        public var listGroupSchedules: [UUID: UUID]?
        public var helpersAnyProgram = false
        public var vpnKillSwitch = false
        public var noVPNProfile: Profile?
        public var unknownNetworkProfile: Profile?
        public var profileNetwork: String?
        public var localRanges: [String] = []
        public var encryptsSavedCopy: Bool = true
        public var inspection = InspectionSettings()
        public var activeInterfaceKinds: Set<NetworkInterface.Kind>?
        public var routingEnabled: Bool = false
        public var linkFallbacks: Set<UUID> = []
        public var routeNetworks: [UUID: Set<NetworkSignature>] = [:]
        public var routeViaVPN: Bool = false
        public var callMode: Bool = false
        public var callModeApps: [AppRef] = []
        public var dataLimited: [AppRef] = []
        public var dataLimitUntil: Date?
        public var speedLimits: [SpeedLimit] = []
        public var newServerWatches: [ServerWatch] = []
        public var exitCountries: [String: String] = [:]
        public var exitReadAt: Date?
        public var revertWindow: RevertWindow?

        public func inForce(vpnCarriesTraffic: Bool, trustingProfile: Bool = true) -> Configuration {
            let other = !vpnCarriesTraffic ? noVPNProfile : nil
            guard let other = other ?? (trustingProfile ? nil : unknownNetworkProfile) else { return self }
            var changed = self
            changed.profile = other
            changed.mode = other.mode
            return changed
        }

        public static let alertTimeouts = 10...600
        public var heldSeconds: Int { min(max(alertTimeout, Self.alertTimeouts.lowerBound), Self.alertTimeouts.upperBound) }

        public init(rules: [Rule] = [], groups: [RuleGroup] = [], blocklists: [Blocklist] = [], appGroups: [AppGroup] = [],
                    profile: Profile? = nil, mode: OperatingMode = .alert, filterEnabled: Bool = true,
                    allowIncomingFromLocalNetwork: Bool = true, pause: FilterPause? = nil, lockdown: Bool = false,
                    monitorOnly: Bool = false, order: [UUID]? = nil, hostGroups: [HostGroup] = [], portGroups: [PortGroup] = [],
                    alertTimeout: Int = 120, allowUnanswered: Bool = false,
                    readServerNames: Bool = false) {
            (self.rules, self.groups, self.blocklists, self.appGroups) = (rules, groups, blocklists, appGroups)
            (self.profile, self.mode, self.filterEnabled, self.pause) = (profile, mode, filterEnabled, pause)
            (self.allowIncomingFromLocalNetwork, self.lockdown, self.monitorOnly) = (allowIncomingFromLocalNetwork, lockdown, monitorOnly)
            (self.order, self.hostGroups, self.portGroups) = (order, hostGroups, portGroups)
            (self.alertTimeout, self.allowUnanswered, self.readServerNames) = (alertTimeout, allowUnanswered, readServerNames)
        }

        private enum CodingKeys: String, CodingKey {
            case rules, groups, blocklists, appGroups, profile, mode, filterEnabled, allowIncomingFromLocalNetwork, pause, lockdown, monitorOnly, order, hostGroups, portGroups, alertTimeout, allowUnanswered, readServerNames, schedules, listSchedules, listGroupSchedules, helpersAnyProgram, vpnKillSwitch, noVPNProfile, localRanges, encryptsSavedCopy, inspection
            case routingEnabled, linkFallbacks, routeNetworks, routeViaVPN, callMode, callModeApps, dataLimited, dataLimitUntil, speedLimits, exitCountries, exitReadAt
            case unknownNetworkProfile, profileNetwork, revertWindow, newServerWatches, blocklistsFollowAliases, deniesWithoutApp, countsUnknownCountries
        }

        public init(from decoder: Decoder) throws {
            self.init()
            let c = try decoder.container(keyedBy: CodingKeys.self)
            rules = try c.decode([Rule].self, forKey: .rules)
            groups = try c.decode([RuleGroup].self, forKey: .groups)
            blocklists = try c.decode([Blocklist].self, forKey: .blocklists)
            appGroups = try c.decode([AppGroup].self, forKey: .appGroups)
            mode = try c.decode(OperatingMode.self, forKey: .mode)
            filterEnabled = try c.decode(Bool.self, forKey: .filterEnabled)
            try c.fill(&profile, .profile)
            try c.fill(&allowIncomingFromLocalNetwork, .allowIncomingFromLocalNetwork)
            try c.fill(&pause, .pause)
            try c.fill(&lockdown, .lockdown)
            try c.fill(&monitorOnly, .monitorOnly)
            try c.fill(&order, .order)
            try c.fill(&hostGroups, .hostGroups)
            try c.fill(&portGroups, .portGroups)
            try c.fill(&alertTimeout, .alertTimeout)
            try c.fill(&allowUnanswered, .allowUnanswered)
            try c.fill(&readServerNames, .readServerNames)
            c.fillLeniently(&blocklistsFollowAliases, .blocklistsFollowAliases)
            c.fillLeniently(&deniesWithoutApp, .deniesWithoutApp)
            c.fillLeniently(&countsUnknownCountries, .countsUnknownCountries)
            try c.fill(&schedules, .schedules)
            try c.fill(&listSchedules, .listSchedules)
            try c.fill(&listGroupSchedules, .listGroupSchedules)
            try c.fill(&helpersAnyProgram, .helpersAnyProgram)
            try c.fill(&vpnKillSwitch, .vpnKillSwitch)
            try c.fill(&noVPNProfile, .noVPNProfile)
            try c.fill(&unknownNetworkProfile, .unknownNetworkProfile)
            try c.fill(&profileNetwork, .profileNetwork)
            try c.fill(&localRanges, .localRanges)
            try c.fill(&encryptsSavedCopy, .encryptsSavedCopy)
            try c.fill(&routingEnabled, .routingEnabled)
            try c.fill(&linkFallbacks, .linkFallbacks)
            c.fillLeniently(&routeNetworks, .routeNetworks)
            c.fillLeniently(&routeViaVPN, .routeViaVPN)
            try c.fill(&callMode, .callMode)
            try c.fill(&callModeApps, .callModeApps)
            try c.fill(&dataLimited, .dataLimited)
            try c.fill(&dataLimitUntil, .dataLimitUntil)
            try c.fill(&speedLimits, .speedLimits)
            try c.fill(&exitCountries, .exitCountries)
            try c.fill(&exitReadAt, .exitReadAt)
            try c.fill(&inspection, .inspection)
            try c.fill(&revertWindow, .revertWindow)
            c.fillLeniently(&newServerWatches, .newServerWatches)
        }
    }
}
