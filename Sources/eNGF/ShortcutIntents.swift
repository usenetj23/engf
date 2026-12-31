import AppIntents
import ENGFCore
import ENGFUI

func loadedModel() async throws -> AppModel {
    let model = AppRuntime.shared.model
    for _ in 0..<100 where !model.isLoaded { try await Task.sleep(for: .milliseconds(100)) }
    guard model.isLoaded else { throw ShortcutError.notReady }
    return model
}

func namesModel() async throws -> AppModel? {
    let model = try await loadedModel()
    return model.isContentHidden ? nil : model
}

func run(_ action: ShortcutAction) async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
    let model = try await loadedModel()
    let summary = try model.runShortcut(action)
    return .result(value: summary, dialog: "\(summary.replacingOccurrences(of: "\n", with: ", "))")
}

enum ModeChoice: String, AppEnum {
    case alert, silentAllow, silentDeny

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Operating Mode"
    static let caseDisplayRepresentations: [ModeChoice: DisplayRepresentation] = [
        .alert: "Alert", .silentAllow: "Silent Allow", .silentDeny: "Silent Deny",
    ]

    var mode: OperatingMode {
        switch self {
        case .alert: .alert
        case .silentAllow: .silentAllow
        case .silentDeny: .silentDeny
        }
    }
}

struct ProfileChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Profile"
    static let defaultQuery = ProfileChoiceQuery()

    let id: UUID
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct ProfileChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [ProfileChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }

    func suggestedEntities() async throws -> [ProfileChoice] {
        try await namesModel()?.profiles.map { ProfileChoice(id: $0.id, name: $0.name) } ?? []
    }
}

struct StatusIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Status"
    static let description = IntentDescription("Returns the filter status, operating mode, lockdown and profile. Changes nothing.")
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.status) }
}

struct LockdownIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Lockdown"
    static let description = IntentDescription("Lockdown cuts every connection except Allow rules and the local network. Turning it off needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Lockdown", description: "On starts lockdown, off lifts it.", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setLockdown(isOn)) }
}

struct ModeIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Operating Mode"
    static let description = IntentDescription("Chooses what happens to connections no rule covers. A less strict mode needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Mode", description: "Alert asks, Silent Allow lets through, Silent Deny blocks.") var mode: ModeChoice
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setMode(mode.mode)) }
}

struct PauseIntent: AppIntent {
    static let title: LocalizedStringResource = "Pause eNGF Protection"
    static let description = IntentDescription("Allows every connection for the chosen minutes. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Minutes", description: "From 1 to 1440.", default: 5, inclusiveRange: (1, 1_440)) var minutes: Int
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.pause(minutes: minutes)) }
}

struct ResumeIntent: AppIntent {
    static let title: LocalizedStringResource = "Resume eNGF Protection"
    static let description = IntentDescription("Ends a pause now, so rules apply again.")
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.resume) }
}

struct ProfileIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch eNGF Profile"
    static let description = IntentDescription("Switches to another profile, with its mode, rule groups and blocklists. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Profile", description: "The profile to switch to.") var profile: ProfileChoice
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.switchProfile(profile.id)) }
}

enum RangeChoice: String, AppEnum {
    case hour, day, week, month

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Time Range"
    static let caseDisplayRepresentations: [RangeChoice: DisplayRepresentation] = [
        .hour: "Last hour", .day: "Last 24 hours", .week: "Last 7 days", .month: "Last 30 days",
    ]

    var range: TrafficRange {
        switch self {
        case .hour: .h1
        case .day: .h24
        case .week: .d7
        case .month: .d30
        }
    }
}

enum SpanChoice: String, AppEnum {
    case fiveMinutes, untilLogout

    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Duration"
    static let caseDisplayRepresentations: [SpanChoice: DisplayRepresentation] = [
        .fiveMinutes: "For 5 Minutes", .untilLogout: "Until Logout",
    ]

    var span: TemporarySpan { self == .fiveMinutes ? .fiveMinutes : .untilLogout }
}

nonisolated func listing(_ lines: [String]) -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
    let text = lines.isEmpty ? String(localized: "Nothing found") : lines.prefix(5).joined(separator: "; ")
    return .result(value: lines, dialog: "\(text)")
}

struct ConnectionsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Connections"
    static let description = IntentDescription("Lists recorded connections, newest first, one per line. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Application", description: "Name or bundle identifier. Leave empty for all.") var application: String?
    @Parameter(title: "Only Live", description: "Leave out closed and blocked connections.", default: true) var liveOnly: Bool
    @Parameter(title: "Limit", default: 50, inclusiveRange: (1, 500)) var limit: Int
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        return listing(try await model.shortcutConnections(app: application, liveOnly: liveOnly, limit: limit))
    }
}

struct BlockedIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Blocked Connections"
    static let description = IntentDescription("Lists connections blocked recently. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Application", description: "Name or bundle identifier. Leave empty for all.") var application: String?
    @Parameter(title: "Minutes", description: "How far back to look.", default: 60, inclusiveRange: (1, 10_080)) var minutes: Int
    @Parameter(title: "Limit", default: 50, inclusiveRange: (1, 500)) var limit: Int
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        return listing(try await model.shortcutBlocked(app: application, minutes: minutes, limit: limit))
    }
}

struct StatisticsIntent: AppIntent {
    static let title: LocalizedStringResource = "Get eNGF Traffic Statistics"
    static let description = IntentDescription("Data received and sent, connections and denials, with the busiest applications. Needs Shortcuts may read connections in eNGF Settings.")
    @Parameter(title: "Time Range", default: .day) var range: RangeChoice
    @Parameter(title: "Application", description: "Name or bundle identifier. Leave empty for all.") var application: String?
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        return listing(try await model.shortcutStatistics(app: application, range: range.range))
    }
}

struct DenyApplicationIntent: AppIntent {
    static let title: LocalizedStringResource = "Deny Application in eNGF"
    static let description = IntentDescription("Blocks new connections of an application for a while. Cancel it from the eNGF menu bar panel.")
    @Parameter(title: "Application", description: "Exact name or bundle identifier.") var application: String
    @Parameter(title: "Duration", default: .fiveMinutes) var duration: SpanChoice
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let model = try await loadedModel()
        let done = try await model.shortcutDeny(app: application, duration.span)
        return .result(value: done, dialog: "\(done)")
    }
}

struct RuleGroupChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Rule Group"
    static let defaultQuery = RuleGroupChoiceQuery()
    let id: UUID
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct RuleGroupChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [RuleGroupChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [RuleGroupChoice] {
        try await namesModel()?.groups.map { RuleGroupChoice(id: $0.id, name: $0.name) } ?? []
    }
}

struct SeparatorChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Separator"
    static let defaultQuery = SeparatorChoiceQuery()
    let id: UUID
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct SeparatorChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [SeparatorChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [SeparatorChoice] {
        try await namesModel()?.separatorNames.map { SeparatorChoice(id: $0.id, name: $0.name) } ?? []
    }
}

struct BlocklistChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Blocklist"
    static let defaultQuery = BlocklistChoiceQuery()
    let id: UUID
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct BlocklistChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [BlocklistChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [BlocklistChoice] {
        try await namesModel()?.blocklists.map { BlocklistChoice(id: $0.id, name: $0.name) } ?? []
    }
}

struct HostsChoice: AppEntity {
    static let typeDisplayRepresentation: TypeDisplayRepresentation = "Hosts File Version"
    static let defaultQuery = HostsChoiceQuery()
    let id: UUID
    let name: String
    var displayRepresentation: DisplayRepresentation { DisplayRepresentation(title: "\(name)") }
}

struct HostsChoiceQuery: EntityQuery {
    func entities(for identifiers: [UUID]) async throws -> [HostsChoice] {
        try await suggestedEntities().filter { identifiers.contains($0.id) }
    }
    func suggestedEntities() async throws -> [HostsChoice] {
        try await namesModel()?.hostsProfiles.map { HostsChoice(id: $0.id, name: $0.name) } ?? []
    }
}

struct RuleGroupIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Rule Group"
    static let description = IntentDescription("Turns a rule group on or off. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Rule Group") var group: RuleGroupChoice
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setRuleGroup(group.id, isOn)) }
}

struct SeparatorIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Separator"
    static let description = IntentDescription("Turns every rule under a separator on or off. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Separator") var separator: SeparatorChoice
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setSeparator(separator.id, isOn)) }
}

struct BlocklistIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Blocklist"
    static let description = IntentDescription("Turns a blocklist on or off. Turning one off needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Blocklist") var list: BlocklistChoice
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setBlocklist(list.id, isOn)) }
}

struct UpdateBlocklistsIntent: AppIntent {
    static let title: LocalizedStringResource = "Update eNGF Blocklists"
    static let description = IntentDescription("Downloads subscribed blocklists now and returns the result for each.")
    @Parameter(title: "Blocklist", description: "Leave empty for all subscribed lists.") var list: BlocklistChoice?
    func perform() async throws -> some IntentResult & ReturnsValue<[String]> & ProvidesDialog {
        let model = try await loadedModel()
        return listing(try await model.shortcutUpdateBlocklists(list?.id))
    }
}

struct AutomaticProfilesIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Automatic Profile Switching"
    static let description = IntentDescription("Turns switching profiles by schedule and network on or off. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setAutomaticProfiles(isOn)) }
}

struct ProfileScheduleIntent: AppIntent {
    static let title: LocalizedStringResource = "Set eNGF Profile Schedule"
    static let description = IntentDescription("Turns the schedule of one profile on or off. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Profile") var profile: ProfileChoice
    @Parameter(title: "On", default: true) var isOn: Bool
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog { try await run(.setProfileSchedule(profile.id, isOn)) }
}

struct HostsIntent: AppIntent {
    static let title: LocalizedStringResource = "Switch eNGF Hosts File"
    static let description = IntentDescription("Writes a kept version to the system hosts file. macOS asks for the administrator password. Needs Shortcuts may lower protection in eNGF Settings.")
    @Parameter(title: "Version") var version: HostsChoice
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let model = try await loadedModel()
        let done = try await model.shortcutHosts(version.id)
        return .result(value: done, dialog: "\(done)")
    }
}

struct RestoreHostsIntent: AppIntent {
    static let title: LocalizedStringResource = "Restore eNGF Hosts File"
    static let description = IntentDescription("Puts back the hosts file from before eNGF changed it. macOS asks for the administrator password. Needs Shortcuts may lower protection in eNGF Settings.")
    func perform() async throws -> some IntentResult & ReturnsValue<String> & ProvidesDialog {
        let model = try await loadedModel()
        let done = try await model.shortcutHosts(nil)
        return .result(value: done, dialog: "\(done)")
    }
}

struct ENGFShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: StatusIntent(), phrases: ["Get \(.applicationName) status"],
                    shortTitle: "Status", systemImageName: "shield")
        AppShortcut(intent: LockdownIntent(), phrases: ["Set \(.applicationName) lockdown"],
                    shortTitle: "Lockdown", systemImageName: "lock.fill")
        AppShortcut(intent: PauseIntent(), phrases: ["Pause \(.applicationName)"],
                    shortTitle: "Pause", systemImageName: "pause")
        AppShortcut(intent: ResumeIntent(), phrases: ["Resume \(.applicationName)"],
                    shortTitle: "Resume", systemImageName: "play.fill")
        AppShortcut(intent: ConnectionsIntent(), phrases: ["Get \(.applicationName) connections"],
                    shortTitle: "Connections", systemImageName: "network")
        AppShortcut(intent: StatisticsIntent(), phrases: ["Get \(.applicationName) statistics"],
                    shortTitle: "Statistics", systemImageName: "chart.bar")
        AppShortcut(intent: FilterEverythingIntent(), phrases: ["Filter \(.applicationName) by application"],
                    shortTitle: "Filter Everything", systemImageName: "line.3.horizontal.decrease.circle")
        AppShortcut(intent: TakeSnapshotIntent(), phrases: ["Take \(.applicationName) snapshot"],
                    shortTitle: "Snapshot", systemImageName: "camera")
    }
}
