import Foundation
import ENGFCore

struct FeatureAvailability: Equatable, Sendable {
    var ai = false
    var reputation = false
    var virusTotal = false
    var shodan = false
    var censys = false
    var urlscan = false
    var portIntel = false
    var popularity = false
    var programs = false
    var owner = false
    var locations = false
    var exitCountry = false
    var routing = false
    var dnsProtection = false
    var inspection = false
    var detection = false
    var captureAccess = false
    var webhook = false
    var syslog = false
    var reports = false

    var lookups: Bool { reputation || virusTotal || shodan || censys || urlscan }
}

extension AppModel {
    var features: FeatureAvailability {
        FeatureAvailability(
            ai: aiConfigured,
            reputation: !settings.threatIntelAccounts.isEmpty,
            virusTotal: virusTotalReady,
            shodan: shodanReady,
            censys: censysReady,
            urlscan: urlscanReady,
            portIntel: settings.lookUpPorts,
            popularity: settings.lookUpPopularity,
            programs: settings.lookUpPrograms,
            owner: ownerDatabaseLoaded,
            locations: settings.showLocations,
            exitCountry: usesExitCountry,
            routing: settings.routingEnabled,
            dnsProtection: settings.dnsProtectionEnabled,
            inspection: settings.inspectionEnabled,
            detection: settings.inspectionEnabled && settings.intrusionDetection,
            captureAccess: Self.carriesCaptureAccess,
            webhook: !settings.webhookURL.isEmpty,
            syslog: !settings.syslogTarget.isEmpty,
            reports: settings.reportSchedule != .off)
    }

    public var goMenuRoutes: [Route] { Route.goMenu(features: features) }

    private static let carriesCaptureAccess = EndpointIPC.isEmbedded(in: Bundle.main.bundleURL)
}

extension Route {
    func isGated(by features: FeatureAvailability) -> Bool {
        switch self {
        case .map: !features.locations
        default: false
        }
    }

    func isListed(by features: FeatureAvailability, current: Route) -> Bool {
        self == current || !isGated(by: features)
    }

    static func goMenu(features: FeatureAvailability) -> [Route] {
        allCases.filter { $0.shortcutKey != nil && !$0.isGated(by: features) }
    }
}
