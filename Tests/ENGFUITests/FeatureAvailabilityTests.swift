import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Feature availability") struct FeatureAvailabilityTests {
    private static func model(_ change: (inout AppSettings) -> Void = { _ in }) -> AppModel {
        let m = AppModel(store: try! Store(location: .memory))
        change(&m.settings)
        return m
    }

    @Test func everyFeatureIsOffOnDefaults() {
        let f = Self.model().features
        #expect(!f.ai && !f.reputation && !f.virusTotal && !f.shodan && !f.censys && !f.urlscan && !f.lookups)
        #expect(!f.portIntel && !f.popularity && !f.owner && !f.exitCountry && !f.dnsProtection)
        #expect(!f.inspection && !f.detection && !f.captureAccess && !f.webhook && !f.syslog && !f.reports)
    }

    @Test func locationsAndRoutingAreOnByDefault() {
        let f = Self.model().features
        #expect(f.locations && f.routing)
        let off = Self.model { $0.showLocations = false; $0.routingEnabled = false }.features
        #expect(!off.locations && !off.routing)
    }

    @Test func eachSettingTurnsItsFeatureOn() {
        let cases: [(String, (inout AppSettings) -> Void, (FeatureAvailability) -> Bool)] = [
            ("ports", { $0.lookUpPorts = true }, \.portIntel),
            ("popularity", { $0.lookUpPopularity = true }, \.popularity),
            ("programs", { $0.lookUpPrograms = true }, \.programs),
            ("dns", { $0.dnsProtectionEnabled = true }, \.dnsProtection),
            ("inspection", { $0.inspectionEnabled = true }, \.inspection),
            ("webhook", { $0.webhookURL = "https://hooks.example/x" }, \.webhook),
            ("syslog", { $0.syslogTarget = "syslog.example:514" }, \.syslog),
            ("reports", { $0.reportSchedule = .weekly }, \.reports),
        ]
        for (name, change, flag) in cases {
            #expect(flag(Self.model(change).features), "\(name)")
        }
    }

    @Test func detectionNeedsInspection() {
        #expect(!Self.model { $0.intrusionDetection = true }.features.detection)
        #expect(Self.model { $0.intrusionDetection = true; $0.inspectionEnabled = true }.features.detection)
    }

    @Test func aiNeedsTheSwitchAndAnEndpoint() {
        #expect(!Self.model { $0.aiProvider = .custom }.features.ai)
        #expect(Self.model { $0.aiExplanationsEnabled = true; $0.aiProvider = .custom }.features.ai)
        #expect(!Self.model { $0.aiExplanationsEnabled = true; $0.aiProvider = .custom; $0.aiEndpointURL = " " }.features.ai)
    }

    @Test func eachKeyAloneIsALookupService() {
        let cases: [(String, (inout AppSettings) -> Void, (FeatureAvailability) -> Bool)] = [
            ("shodan", { $0.shodanAPIKey = "test-key" }, \.shodan),
            ("censys", { $0.censysToken = "test-key" }, \.censys),
            ("urlscan", { $0.urlscanAPIKey = "test-key" }, \.urlscan),
            ("reputation", { $0.threatIntelProvider = .abuseipdb; $0.threatIntelAPIKey = "test-key" }, \.reputation),
            ("virustotal", { $0.threatIntelProvider = .virustotal; $0.threatIntelAPIKey = "test-key" }, \.virusTotal),
        ]
        for (name, change, flag) in cases {
            let m = Self.model(change)
            #expect(flag(m.features) && m.features.lookups && m.hasLookupServices && m.alertShowsInsight, "\(name)")
        }
    }

    @Test func popularityAloneGivesTheAlertItsServices() {
        let m = Self.model { $0.lookUpPopularity = true }
        #expect(!m.features.lookups && m.hasLookupServices && m.alertShowsInsight)
    }

    @Test func reputationNeedsAKey() {
        let m = Self.model { $0.threatIntelProvider = .abuseipdb }
        #expect(!m.features.reputation && !m.features.lookups && !m.alertShowsInsight)
    }

    @Test func exitCountryFollowsEnabledRules() {
        let m = Self.model()
        var rule = Rule(action: .allow, condition: RuleCondition(app: .any, server: .any, port: .any), isEnabled: true, groupID: UUID())
        rule.exitCountry = ExitCountryRule(countries: ["DE"])
        m.rules = [rule]
        #expect(m.features.exitCountry)
        rule.isEnabled = false
        m.rules = [rule]
        #expect(!m.features.exitCountry)
    }

    @Test func settingsWithoutPopularityDecodeWithItOff() throws {
        let json = try JSONEncoder().encode(AppSettings())
        var object = try #require(try JSONSerialization.jsonObject(with: json) as? [String: Any])
        object["lookUpPopularity"] = nil
        let decoded = try JSONDecoder().decode(AppSettings.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(!decoded.lookUpPopularity)
        var on = AppSettings()
        on.lookUpPopularity = true
        #expect(try JSONDecoder().decode(AppSettings.self, from: JSONEncoder().encode(on)).lookUpPopularity)
    }

    @Test func onlyTheMapIsGatedAndOnlyByLocations() {
        let off = Self.model { $0.showLocations = false }.features
        let on = Self.model().features
        #expect(Route.allCases.filter { $0.isGated(by: off) } == [.map])
        #expect(Route.allCases.filter { $0.isGated(by: on) }.isEmpty)
    }
}
