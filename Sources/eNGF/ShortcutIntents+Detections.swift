import AppIntents
import ENGFCore
import ENGFUI

struct ListDetectionsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Findings"
    static let description = IntentDescription("Lists findings of the detections, newest first. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Priority") var priority: PriorityChoice?
    @Parameter(title: "Limit", default: 20, inclusiveRange: (1, 200)) var limit: Int
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        let lines = try await model.shortcutFindings(atLeast: priority?.severity, limit: limit)
        return listing(lines)
    }
}

struct ListIncidentsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Incidents"
    static let description = IntentDescription("Lists recent incidents with their confidence. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Limit", default: 10, inclusiveRange: (1, 100)) var limit: Int
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        let lines = try await model.shortcutIncidents(limit: limit)
        return listing(lines)
    }
}

struct DetectionPolicyIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Detection Policy"
    static let description = IntentDescription("Chooses what a detection does with a finding. Values you leave empty stay. Turning something off needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Detection") var detection: DetectionChoice
    @Parameter(title: "Notify") var notify: Bool?
    @Parameter(title: "Send to Webhook") var webhook: Bool?
    @Parameter(title: "Block the Host") var block: BlockChoice?
    @Parameter(title: "Capture") var capture: Bool?
    func perform() async throws -> some TextResult {
        let model = try await loadedModel()
        let done = try await model.shortcutSetDetection(detection.id, notify: notify, webhook: webhook, block: block?.block, capture: capture)
        return text(done)
    }
}

struct FeatureIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Feature"
    static let description = IntentDescription("Turns evidence, TLS posture, connection rates (warn only), protocol must match port or routing by rules on or off. Turning one off needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Feature") var feature: FeatureChoice
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutSet(feature.feature, on: isOn)
        return text(done)
    }
}

struct SyslogIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Syslog Forwarding"
    static let description = IntentDescription("Sends findings to a syslog server, or stops. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "On", default: true) var isOn: Bool
    @Parameter(title: "Server", description: "Host or host:port. Leave empty to keep the server that is set.") var server: String?
    func perform() async throws -> some TextResult {
        let done = try await loadedModel().shortcutSetSyslog(on: isOn, server: server)
        return text(done)
    }
}

struct RoutingStateIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Routing State"
    static let description = IntentDescription("Shows whether routing runs and, for each routed rule, the link in use. Needs Shortcuts may read connections in eNGF Settings.")
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let lines = try await loadedModel().shortcutRouting()
        return listing(lines)
    }
}

struct TagsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Application Tags"
    static let description = IntentDescription("Lists the tags of application groups with the groups and rules that use each. Needs Shortcuts may read connections in eNGF Settings.")
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let lines = try await loadedModel().shortcutTags()
        return listing(lines)
    }
}
