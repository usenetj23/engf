import Foundation
import CoreLocation
import os

public enum MacBenchmarkState: String, Sendable, Hashable, Codable, CaseIterable {
    case pass, fail
    case needsAdmin
    case notReadable
    case notApplicable
    case manual

    public var title: String {
        switch self {
        case .pass: "Passed"
        case .fail: "Failed"
        case .needsAdmin: "Needs administrator rights"
        case .notReadable: "Not readable"
        case .notApplicable: "Not applicable"
        case .manual: "Check by hand"
        }
    }

    static let allOfOrder: [MacBenchmarkState] = [.fail, .needsAdmin, .notReadable, .pass, .notApplicable, .manual]
    static let anyOfOrder: [MacBenchmarkState] = [.pass, .fail, .needsAdmin, .notReadable, .notApplicable, .manual]
}

public struct MacBenchmarkResult: Sendable, Hashable {
    public let checkID: String
    public let state: MacBenchmarkState
    public let observed: String?

    public init(checkID: String, state: MacBenchmarkState, observed: String? = nil) {
        self.checkID = checkID
        self.state = state
        self.observed = observed
    }
}

public struct MacBenchmarkReport: Sendable, Hashable {
    public let benchmark: MacBenchmarkCatalog.Benchmark
    public let checks: [MacBenchmarkCheck]
    public let results: [String: MacBenchmarkResult]
    public let checkedAt: Date
    public let sectionNames: [String: String]

    public init(benchmark: MacBenchmarkCatalog.Benchmark, checks: [MacBenchmarkCheck], results: [String: MacBenchmarkResult], checkedAt: Date,
                sectionNames: [String: String] = [:]) {
        self.benchmark = benchmark
        self.checks = checks
        self.results = results
        self.checkedAt = checkedAt
        self.sectionNames = sectionNames
    }

    public func state(of check: MacBenchmarkCheck) -> MacBenchmarkState { results[check.id]?.state ?? .notReadable }

    public func score(_ level: MacBenchmarkLevel) -> MacBenchmarkScore {
        MacBenchmarkScore(states: checks.filter { level.includes($0.reference(for: benchmark)?.level) }.map(state(of:)))
    }
}

public enum MacBenchmarkLevel: String, Sendable, Hashable, CaseIterable {
    case one, two

    public var title: String { self == .one ? "Level 1" : "Level 1 and 2" }

    func includes(_ level: Int?) -> Bool {
        guard let level else { return false }
        return self == .two || level == 1
    }
}

public struct MacBenchmarkScore: Sendable, Hashable {
    public let passed: Int
    public let failed: Int
    public let unreadable: Int
    public let notApplicable: Int
    public let manual: Int

    public init(states: [MacBenchmarkState]) {
        passed = states.count { $0 == .pass }
        failed = states.count { $0 == .fail }
        unreadable = states.count { $0 == .needsAdmin || $0 == .notReadable }
        notApplicable = states.count { $0 == .notApplicable }
        manual = states.count { $0 == .manual }
    }

    public var checked: Int { passed + failed }

    public var percent: Int? { checked == 0 ? nil : passed * 100 / checked }
}

public protocol MacBenchmarkSources: MacSettingsSources {
    func managedPreference(_ key: String, domain: String) -> MacPreferenceValue?
    func attributes(atPath path: String) -> MacFileAttributes?
    func contentsOfDirectory(atPath path: String) -> [String]?
    var isAppleSilicon: Bool { get }
    var locationServicesEnabled: Bool? { get }
    var now: Date { get }
}

public struct MacFileAttributes: Sendable, Hashable {
    public let owner: Int
    public let group: Int
    public let permissions: Int
    public let hasAccessList: Bool

    public init(owner: Int, group: Int, permissions: Int, hasAccessList: Bool = false) {
        self.owner = owner
        self.group = group
        self.permissions = permissions
        self.hasAccessList = hasAccessList
    }
}

public struct SystemMacBenchmarkSources: MacBenchmarkSources {
    private let base: SystemMacSettingsSources
    public var runner: any SecurityCommandRunner { base.runner }

    public init(runner: any SecurityCommandRunner = SystemSecurityCommandRunner()) {
        base = SystemMacSettingsSources(runner: runner)
    }

    public func file(atPath path: String) -> MacFileRead { base.file(atPath: path) }

    public func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? {
        base.preference(key, domain: domain, scope: scope)
    }

    public func managedPreference(_ key: String, domain: String) -> MacPreferenceValue? {
        guard CFPreferencesAppValueIsForced(key as CFString, domain as CFString) else { return nil }
        return base.preference(key, domain: domain, scope: .currentUser)
    }

    public func attributes(atPath path: String) -> MacFileAttributes? {
        var info = stat()
        guard lstat(path, &info) == 0 else { return nil }
        var hasAccessList = false
        if let list = acl_get_link_np(path, ACL_TYPE_EXTENDED) {
            var entry: acl_entry_t?
            hasAccessList = acl_get_entry(list, ACL_FIRST_ENTRY.rawValue, &entry) == 0
            acl_free(UnsafeMutableRawPointer(list))
        }
        return MacFileAttributes(owner: Int(info.st_uid), group: Int(info.st_gid), permissions: Int(info.st_mode) & 0o7777,
                                 hasAccessList: hasAccessList)
    }

    public func contentsOfDirectory(atPath path: String) -> [String]? {
        try? FileManager.default.contentsOfDirectory(atPath: path)
    }

    public var isAppleSilicon: Bool {
        var value: Int32 = 0
        var size = MemoryLayout<Int32>.size
        return sysctlbyname("hw.optional.arm64", &value, &size, nil, 0) == 0 && value == 1
    }

    public var locationServicesEnabled: Bool? { CLLocationManager.locationServicesEnabled() }

    public var now: Date { Date() }
}

public enum MacBenchmarkRunner {
    static let lanes = 4

    public static func run(_ catalog: MacBenchmarkCatalog, macOS major: Int, sources: any MacBenchmarkSources) -> MacBenchmarkReport? {
        guard let benchmark = catalog.benchmark(forMacOS: major) else { return nil }
        let checks = catalog.checks(for: benchmark)
        let context = MacBenchmarkContext(sources: sources)
        let results = OSAllocatedUnfairLock(initialState: [String: MacBenchmarkResult]())
        let next = OSAllocatedUnfairLock(initialState: 0)
        DispatchQueue.concurrentPerform(iterations: min(lanes, max(1, checks.count))) { _ in
            while true {
                let index = next.withLock { value -> Int in defer { value += 1 }; return value }
                guard index < checks.count else { return }
                let result = evaluate(checks[index], context: context)
                results.withLock { $0[result.checkID] = result }
            }
        }
        return MacBenchmarkReport(benchmark: benchmark, checks: checks, results: results.withLock { $0 }, checkedAt: sources.now,
                                  sectionNames: catalog.sections)
    }

    static func evaluate(_ check: MacBenchmarkCheck, context: MacBenchmarkContext) -> MacBenchmarkResult {
        if let hardware = check.hardware, (hardware == .appleSilicon) != context.sources.isAppleSilicon {
            return MacBenchmarkResult(checkID: check.id, state: .notApplicable, observed: hardware == .intel ? "Applies to Intel Macs" : "Applies to Macs with Apple silicon")
        }
        if check.isManual { return MacBenchmarkResult(checkID: check.id, state: .manual) }
        let outcome = combine(check.probes.map { evaluate($0, context: context) }, order: MacBenchmarkState.allOfOrder)
        return MacBenchmarkResult(checkID: check.id, state: outcome.state, observed: outcome.observed)
    }

    static func combine(_ outcomes: [MacBenchmarkOutcome], order: [MacBenchmarkState]) -> MacBenchmarkOutcome {
        for state in order {
            let found = outcomes.filter { $0.state == state }
            if !found.isEmpty {
                let observed = found.compactMap(\.observed)
                return MacBenchmarkOutcome(state, observed.isEmpty ? nil : observed.joined(separator: "; "))
            }
        }
        return MacBenchmarkOutcome(.notReadable)
    }

    static func evaluate(_ probe: MacBenchmarkProbe, context: MacBenchmarkContext) -> MacBenchmarkOutcome {
        let sources = context.sources
        switch probe {
        case .preference(let scope, let domain, let key, let test, let missing):
            let value: MacPreferenceValue? = switch scope {
            case .managed: sources.managedPreference(key, domain: domain)
            case .user: sources.preference(key, domain: domain, scope: .currentUser)
            case .userHost: sources.preference(key, domain: domain, scope: .currentUserThisHost)
            case .allUsers: sources.preference(key, domain: domain, scope: .allUsers)
            }
            return judge(value, test: test, missing: missing, name: key, managed: scope == .managed)
        case .plist(let path, let key, let test, let missing):
            guard let dictionary = context.plist(atPath: path) else {
                if sources.file(atPath: path) == .unreadable { return MacBenchmarkOutcome(.notReadable) }
                return judge(nil, test: test, missing: missing, name: key, managed: false)
            }
            return judge(dictionary[key].map(MacPreferenceValue.init(plist:)), test: test, missing: missing, name: key, managed: false)
        case .command(let command, let contains, let lacks, let exits):
            let result = context.run(command.executable, command.arguments, mergingStandardError: command.mergesStandardError)
            guard exits.contains(result.exitCode) else { return MacBenchmarkOutcome(.notReadable, Self.noAnswer(result.exitCode)) }
            let text = result.stdout.lowercased()
            let passes = contains.allSatisfy { text.contains($0) } && !lacks.contains { text.contains($0) }
            return MacBenchmarkOutcome(passes ? .pass : .fail, MacBenchmarkReaders.summary(of: result.stdout))
        case .launchd(let label, let file):
            switch context.launchdState(label: label, file: file) {
            case .off: return MacBenchmarkOutcome(.pass, "Off")
            case .on: return MacBenchmarkOutcome(.fail, "On")
            case .unknown: return MacBenchmarkOutcome(.notReadable)
            }
        case .files(let paths, let present):
            let exists = paths.contains { sources.file(atPath: $0) != .missing }
            return MacBenchmarkOutcome(exists == present ? .pass : .fail, exists ? "Present" : "Not present")
        case .reader(let name, let argument):
            return MacBenchmarkReaders.read(name, argument: argument, context: context)
        case .admin:
            return MacBenchmarkOutcome(.needsAdmin)
        case .anyOf(let probes):
            return combine(probes.map { evaluate($0, context: context) }, order: MacBenchmarkState.anyOfOrder)
        case .allOf(let probes):
            return combine(probes.map { evaluate($0, context: context) }, order: MacBenchmarkState.allOfOrder)
        }
    }

    static func noAnswer(_ exitCode: Int32) -> String {
        exitCode == SystemSecurityCommandRunner.timedOutExitCode ? "The tool did not answer in time" : "The tool gave no answer"
    }

    static func judge(_ value: MacPreferenceValue?, test: MacBenchmarkTest, missing: MacBenchmarkMissing, name: String, managed: Bool) -> MacBenchmarkOutcome {
        guard let value else {
            if case .absent = test { return MacBenchmarkOutcome(.pass, "\(name) is not set") }
            return MacBenchmarkOutcome(missing.state, managed ? "No profile sets \(name)" : "\(name) is not set")
        }
        let shown: String = switch value {
        case .bool(let flag): flag ? "true" : "false"
        case .number(let number): String(number)
        case .string: "set"
        case .other: "set"
        }
        let observed = managed ? "A profile sets \(name) to \(shown)" : "\(name) is \(shown)"
        let passes: Bool?
        switch (test, value) {
        case (.absent, _): passes = false
        case (.equals(.bool(let wanted)), _): passes = value.asBool.map { $0 == wanted }
        case (.equals(.int(let wanted)), .number(let number)): passes = number == wanted
        case (.equals(.int(let wanted)), .bool(let flag)): passes = (flag ? 1 : 0) == wanted
        case (.equals(.string(let wanted)), .string(let text)): passes = text == wanted
        case (.atMost(let limit), .number(let number)): passes = number <= limit
        case (.atLeast(let limit), .number(let number)): passes = number >= limit
        case (.nonEmpty, .string(let text)): passes = !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default: passes = nil
        }
        guard let passes else { return MacBenchmarkOutcome(.notReadable, observed) }
        return MacBenchmarkOutcome(passes ? .pass : .fail, observed)
    }
}

struct MacBenchmarkOutcome: Sendable, Hashable {
    let state: MacBenchmarkState
    let observed: String?

    init(_ state: MacBenchmarkState, _ observed: String? = nil) {
        self.state = state
        self.observed = observed
    }
}

extension MacBenchmarkMissing {
    var state: MacBenchmarkState {
        switch self {
        case .pass: .pass
        case .fail: .fail
        case .unreadable: .notReadable
        }
    }
}

extension MacPreferenceValue {
    init(plist value: Any) {
        if let number = value as? NSNumber {
            self = CFGetTypeID(number) == CFBooleanGetTypeID() ? .bool(number.boolValue) : .number(number.intValue)
        } else if let text = value as? String {
            self = .string(text)
        } else {
            self = .other
        }
    }
}

final class MacBenchmarkContext: Sendable {
    let sources: any MacBenchmarkSources
    private final class Output: @unchecked Sendable {
        let lock = NSLock()
        var result: (stdout: String, exitCode: Int32)?
    }
    private let outputs = OSAllocatedUnfairLock(initialState: [String: Output]())
    private let settingsRead = OSAllocatedUnfairLock<MacSettings?>(initialState: nil)
    private let settingsLock = NSLock()

    init(sources: any MacBenchmarkSources) {
        self.sources = sources
    }

    func run(_ executable: String, _ arguments: [String], mergingStandardError: Bool = false) -> (stdout: String, exitCode: Int32) {
        let key = ([executable, mergingStandardError ? "2>&1" : ""] + arguments).joined(separator: "\u{0}")
        let output = outputs.withLock { outputs in
            if let output = outputs[key] { return output }
            let output = Output()
            outputs[key] = output
            return output
        }
        output.lock.lock()
        defer { output.lock.unlock() }
        if let result = output.result { return result }
        let result = mergingStandardError ? sources.runner.runMergingStandardError(executable, arguments) : sources.runner.run(executable, arguments)
        output.result = result
        return result
    }

    var settings: MacSettings {
        settingsLock.lock()
        defer { settingsLock.unlock() }
        if let settings = settingsRead.withLock({ $0 }) { return settings }
        let settings = MacSettingsReader.read(sources: CachedSettingsSources(context: self))
        settingsRead.withLock { $0 = settings }
        return settings
    }

    func launchdState(label: String, file: String) -> MacSettingState {
        MacSettingsReader.launchdState(MacSettingsReader.LaunchdJob(label: label, file: file),
                                       overrides: MacSettingsReader.launchdOverrides(sources), sources: sources)
    }

    func plist(atPath path: String) -> [String: Any]? {
        guard case .data(let data) = sources.file(atPath: path) else { return nil }
        return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
    }
}

private struct CachedSettingsSources: MacSettingsSources {
    let context: MacBenchmarkContext
    var runner: any SecurityCommandRunner { CachedRunner(context: context) }
    func file(atPath path: String) -> MacFileRead { context.sources.file(atPath: path) }
    func preference(_ key: String, domain: String, scope: MacPreferenceScope) -> MacPreferenceValue? {
        context.sources.preference(key, domain: domain, scope: scope)
    }
}

private struct CachedRunner: SecurityCommandRunner {
    let context: MacBenchmarkContext
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) { context.run(executable, args) }
    func runMergingStandardError(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32) {
        context.run(executable, args, mergingStandardError: true)
    }
}
