import ENGFRust
import Foundation

public enum SavedConfiguration: Sendable {
    case none
    case ready(FilterConfiguration)
    case keyUnavailable
    case keyGone
    case damaged(reason: String)

    public var isUnread: Bool {
        switch self {
        case .none, .ready: false
        case .keyUnavailable, .keyGone, .damaged: true
        }
    }

    public var waitsForKey: Bool {
        switch self {
        case .keyUnavailable, .keyGone: true
        case .none, .ready, .damaged: false
        }
    }

    public var hasNoRules: Bool {
        switch self {
        case .none, .damaged: true
        case .ready, .keyUnavailable, .keyGone: false
        }
    }

    public func isInForce(_ fault: ConfigurationFault?) -> Bool { if case .ready = self { fault == nil } else { false } }

    public static func read(_ data: Data, maximumBytes: Int = ConfigurationUpdate.maximumBytes) -> SavedConfiguration {
        guard data.count <= maximumBytes else { return .damaged(reason: stored("the saved file is too large")) }
        guard var configuration = FilterIPC.decode(FilterConfiguration.self, from: data) else { return .damaged(reason: stored("the saved file cannot be decoded")) }
        if let reading = try? FilterReading(data, isSaved: true) { reading.holdBackUnknown(in: &configuration) }
        return .ready(configuration)
    }

    public static func resolve(main: SavedConfiguration, previous: @autoclosure () -> SavedConfiguration, wasSaved: @autoclosure () -> Bool = true,
                               now: Date = Date()) -> (saved: SavedConfiguration, fault: ConfigurationFault?) {
        var copy = SavedConfiguration.none, found = engf_saved_start(main.code, false, 0, true)
        if found == 6 {
            copy = previous()
            found = engf_saved_start(main.code, true, copy.code, wasSaved())
        }
        switch found {
        case 0: return (.none, nil)
        case 1: return (main, nil)
        case 2: return (copy, ConfigurationFault(kind: .restoredPrevious, reason: main.whyUnusable, at: now))
        case 3: return (.keyUnavailable, ConfigurationFault(kind: .keyUnavailable, reason: FilterProblem.keyNotGiven, at: now))
        case 4: return (.keyGone, ConfigurationFault(kind: .unusableSaved, reason: main.whyUnusable, at: now))
        default: return (.damaged(reason: main.whyUnusable), ConfigurationFault(kind: .unusableSaved, reason: main.whyUnusable, at: now))
        }
    }

    private var code: UInt8 {
        switch self {
        case .none: 0
        case .ready: 1
        case .keyUnavailable: 2
        case .keyGone: 3
        case .damaged: 4
        }
    }

    private var whyUnusable: String {
        switch self {
        case .keyGone: FilterProblem.keyGone
        case .damaged(let reason): reason
        case .none, .ready, .keyUnavailable: stored("the saved file is missing")
        }
    }
}

public struct SavedSwitches: Codable, Equatable, Sendable {
    public var filterEnabled: Bool
    public var lockdown: Bool
    public var monitorOnly: Bool
    public var pause: FilterPause?
    public var mode: OperatingMode?
    public var window: RevertWindow?
    public var risky: Set<RiskyChange>?
    public var waiting: Set<RiskyChange>?
    public var riskyRules: Set<UUID>?
    public var waitingRules: Set<UUID>?

    static let maximumRules = 1_000
    private static let maximumBytes = 128 * 1024

    public init(_ configuration: FilterConfiguration) {
        (filterEnabled, lockdown, monitorOnly, pause) = (configuration.filterEnabled, configuration.lockdown, configuration.monitorOnly, configuration.pause)
        mode = configuration.mode
        window = configuration.revertWindow.flatMap { $0.replacing(plan: $0.plan?.switches) }
        risky = configuration.riskyKinds
        waiting = configuration.revertWindow?.plan?.kinds ?? []
        let ids = Set(configuration.rules.filter { $0.riskyKind != nil }.map(\.id))
        if ids.count <= Self.maximumRules {
            riskyRules = ids
            waitingRules = ids.intersection(configuration.revertWindow?.plan?.ruleIDs ?? [])
        }
    }

    public var data: Data? { FilterIPC.encode(self) }

    public static func read(_ data: Data) -> SavedSwitches? { data.count <= maximumBytes ? FilterIPC.decode(SavedSwitches.self, from: data) : nil }

    public func tightening(_ older: FilterConfiguration, at now: Date = Date(), boot: Date = SystemBoot.time()) -> FilterConfiguration {
        var tight = older
        tight.filterEnabled = older.filterEnabled || filterEnabled
        tight.lockdown = older.lockdown || lockdown
        tight.monitorOnly = older.monitorOnly && monitorOnly
        let pauses = [older.pause, pause].compactMap(\.self).filter { $0.isCurrent(at: now, boot: boot) }
        tight.pause = pauses.count == 2 ? pauses.min { ($0.until ?? .distantFuture) < ($1.until ?? .distantFuture) } : nil
        if let mode, ManagementPolicy.stricter(mode, than: older.mode) { tight.mode = mode }
        tight.revertWindow = window(over: older)
        return tight
    }

    private func window(over older: FilterConfiguration) -> RevertWindow? {
        let (risky, waiting) = (risky ?? [], waiting ?? [])
        var plan = older.revertWindow?.plan?.keeping({ kind, id in
            if let id, let riskyRules, let waitingRules { return !riskyRules.contains(id) || waitingRules.contains(id) }
            return !risky.contains(kind) || waiting.contains(kind)
        }, of: older) ?? RevertPlan()
        let isOlderOpen = !plan.isEmpty
        if lockdown { plan.putsBack(lockdown: window?.plan?.lockdown) }
        if mode == .silentDeny { plan.putsBack(mode: window?.plan?.mode) }
        guard var open = window ?? older.revertWindow else { return nil }
        if isOlderOpen, let older = older.revertWindow { open.deadline = max(open.deadline, older.deadline) }
        return open.replacing(plan: plan)
    }

    public func configuration(at now: Date = Date(), boot: Date = SystemBoot.time()) -> FilterConfiguration {
        var configuration = FilterConfiguration(mode: mode ?? .alert, filterEnabled: filterEnabled, pause: pause.flatMap { $0.isCurrent(at: now, boot: boot) ? $0 : nil },
                                                lockdown: lockdown, monitorOnly: monitorOnly)
        configuration.revertWindow = window
        return configuration
    }
}
