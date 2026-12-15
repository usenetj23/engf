import AppIntents
import ENGFCore
import ENGFUI


struct AppChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Application"
    static let defaultQuery = AppChoiceQuery()
    let id: String
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct AppChoiceQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [AppChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [AppChoice] {
        try await loadedModel().shortcutApplications.map { AppChoice(id: $0.id, name: $0.name) }
    }
}

struct CountryChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Country"
    static let defaultQuery = CountryChoiceQuery()
    let id: String
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct CountryChoiceQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [CountryChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [CountryChoice] {
        try await loadedModel().shortcutCountries.map { CountryChoice(id: $0.code, name: $0.name) }
    }
}

struct SnapshotChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Snapshot"
    static let defaultQuery = SnapshotChoiceQuery()
    let id: UUID
    let name: String
    let createdAt: Date
    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(title: "\(name)", subtitle: "\(createdAt.formatted(date: .abbreviated, time: .shortened))")
    }
}

struct SnapshotChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [SnapshotChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [SnapshotChoice] {
        let model = try await loadedModel()
        let list = (try? await model.shortcutSnapshots()) ?? []
        return list.map { SnapshotChoice(id: $0.id, name: $0.name, createdAt: $0.createdAt) }
    }
}

struct DetectionChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Detection"
    static let defaultQuery = DetectionChoiceQuery()
    let id: String
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct DetectionChoiceQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [DetectionChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [DetectionChoice] {
        try await loadedModel().shortcutDetectionKinds.map { DetectionChoice(id: $0.id, name: $0.title) }
    }
}

struct ScreenChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Screen"
    static let defaultQuery = ScreenChoiceQuery()
    let id: String
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct ScreenChoiceQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws -> [ScreenChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [ScreenChoice] {
        try await loadedModel().shortcutScreens.map { ScreenChoice(id: $0.id, name: $0.title) }
    }
}

enum ScopePeriodChoice: String, AppEnum {
    case m5, h1, h24, d7, d30, m12

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Period"
    static let caseDisplayRepresentations: [ScopePeriodChoice: DisplayRepresentation] = [
        .m5: "Last 5 minutes", .h1: "Last hour", .h24: "Last 24 hours", .d7: "Last 7 days", .d30: "Last 30 days", .m12: "Last 12 months",
    ]
    var range: TrafficRange { TrafficRange(rawValue: rawValue) ?? .h24 }
}

enum ReportPeriodChoice: String, AppEnum {
    case day, week, month

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Report Period"
    static let caseDisplayRepresentations: [ReportPeriodChoice: DisplayRepresentation] = [
        .day: "Last 24 hours", .week: "Last 7 days", .month: "Last 30 days",
    ]
    var period: ComparisonPeriod { ComparisonPeriod(rawValue: rawValue) ?? .week }
}

enum PriorityChoice: String, AppEnum {
    case info, warning, critical

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Priority"
    static let caseDisplayRepresentations: [PriorityChoice: DisplayRepresentation] = [
        .info: "Info and above", .warning: "Warning and above", .critical: "Critical only",
    ]
    var severity: AlertSeverity { AlertSeverity(rawValue: rawValue) ?? .info }
}

enum BlockChoice: String, AppEnum {
    case none, day, forever

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Block the Host"
    static let caseDisplayRepresentations: [BlockChoice: DisplayRepresentation] = [
        .none: "Do not block", .day: "For a day", .forever: "Until removed",
    ]
    var block: DetectionPolicy.Block { DetectionPolicy.Block(rawValue: rawValue) ?? .none }
}

enum FeatureChoice: String, AppEnum {
    case keepEvidence, tlsPosture, connectionRates, protocolMustMatchPort, routingByRules

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Feature"
    static let caseDisplayRepresentations: [FeatureChoice: DisplayRepresentation] = [
        .keepEvidence: "Keep Evidence", .tlsPosture: "TLS Posture", .connectionRates: "Connection Rates",
        .protocolMustMatchPort: "Protocol Must Match Port", .routingByRules: "Routing by Rules",
    ]
    var feature: ShortcutFeature { ShortcutFeature(rawValue: rawValue) ?? .keepEvidence }
}
