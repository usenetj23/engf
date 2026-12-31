import Foundation
@testable import ENGFCore



final class ReferenceCaptureProcessTable: @unchecked Sendable {
    static let capacity = 16_384
    static let grace: TimeInterval = 5
    static let evictionBatch = 1_024
    private static let pruneInterval: TimeInterval = 1

    private struct Execution: Hashable {
        var pid: Int32
        var version: Int32
    }

    private struct Entry {
        var program: CaptureResponsible
        var sequence: UInt64
        var ended: TimeInterval?
    }

    private struct Vouched {
        var version: Int32?
        var program: CaptureResponsible
    }

    private let lock = NSLock()
    private var entries: [Execution: Entry] = [:]
    private var current: [Int32: Int32] = [:]
    private var vouched: [Int32: Vouched] = [:]
    private var sequence: UInt64 = 0
    private var lastPrune: TimeInterval = 0

    init() {}

    static var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    func executed(pid: Int32, version: Int32, as program: CaptureResponsible, at now: TimeInterval = ReferenceCaptureProcessTable.now) {
        lock.withLock { store(Execution(pid: pid, version: version), program, now) }
    }

    func forked(child: Int32, childVersion: Int32, parent: Int32, parentVersion: Int32,
                       at now: TimeInterval = ReferenceCaptureProcessTable.now) {
        lock.withLock {
            guard let program = find(Execution(pid: parent, version: parentVersion), now) else {
                end(pid: child, now)
                return
            }
            store(Execution(pid: child, version: childVersion), program, now)
        }
    }

    func exited(pid: Int32, version: Int32, at now: TimeInterval = ReferenceCaptureProcessTable.now) {
        lock.withLock {
            if current[pid] == version { end(pid: pid, now) }
            if let vouch = vouched[pid], vouch.version == nil || vouch.version == version { vouched[pid] = nil }
        }
    }

    func learned(_ process: RunningProcess, at now: TimeInterval = ReferenceCaptureProcessTable.now) {
        lock.withLock {
            if let known = current[process.pid], process.version &- known <= 0 { return }
            store(Execution(pid: process.pid, version: process.version), process.program, now)
        }
    }

    func vouch(pid: Int32, version: Int32, as program: CaptureResponsible) {
        lock.withLock { vouched[pid] = Vouched(version: version, program: program) }
    }

    func forget(pid: Int32) { lock.withLock { _ = vouched.removeValue(forKey: pid) } }

    func lookup(pid: Int32, version: Int32, at now: TimeInterval = ReferenceCaptureProcessTable.now) -> CaptureResponsible? {
        lock.withLock { find(Execution(pid: pid, version: version), now) }
    }

    var count: Int { lock.withLock { current.count } }
    var storedCount: Int { lock.withLock { entries.count } }

    private func find(_ execution: Execution, _ now: TimeInterval) -> CaptureResponsible? {
        if let vouch = vouched[execution.pid], vouch.version == nil || vouch.version == execution.version { return vouch.program }
        guard let entry = entries[execution], !Self.isOver(entry, now) else { return nil }
        return entry.program
    }

    private static func isOver(_ entry: Entry, _ now: TimeInterval) -> Bool {
        entry.ended.map { now - $0 > grace } ?? false
    }

    private func store(_ execution: Execution, _ program: CaptureResponsible, _ now: TimeInterval) {
        if current[execution.pid] != execution.version { end(pid: execution.pid, now) }
        prune(now)
        if entries[execution] == nil, entries.count >= Self.capacity { evict() }
        sequence &+= 1
        entries[execution] = Entry(program: program, sequence: sequence)
        current[execution.pid] = execution.version
    }

    private func end(pid: Int32, _ now: TimeInterval) {
        guard let version = current.removeValue(forKey: pid) else { return }
        entries[Execution(pid: pid, version: version)]?.ended = now
    }

    private func prune(_ now: TimeInterval) {
        guard now - lastPrune >= Self.pruneInterval else { return }
        lastPrune = now
        guard entries.count > current.count else { return }
        entries = entries.filter { !Self.isOver($0.value, now) }
    }

    private func evict() {
        let order = entries.sorted { a, b in
            (a.value.ended == nil) == (b.value.ended == nil) ? a.value.sequence < b.value.sequence : a.value.ended != nil
        }
        for execution in order.prefix(Self.evictionBatch).map(\.key) {
            entries[execution] = nil
            if current[execution.pid] == execution.version { current[execution.pid] = nil }
        }
    }
}

struct ReferenceProtectedPlaces: Sendable, Hashable {
    enum Place: Sendable, Hashable { case data, app }

    static let openSubfolders = ["Captures", "detonation"]

    let dataFolders: [String]
    let apps: [String]
    let movableParents: [String]

    init(homes: [String], extensionIDs: [String] = [], app: String = "/Applications/eNGF.app") {
        let homes = Array(Set(homes.filter { $0.hasPrefix("/") && $0.count > 1 })).sorted()
        dataFolders = homes.map { $0 + "/Library/Application Support/eNGF" }
            + extensionIDs.map { "/Library/Application Support/" + $0 }
        movableParents = homes.flatMap { [$0 + "/Library", $0 + "/Library/Application Support"] }
        apps = [app]
    }

    func place(of path: String) -> Place? {
        for folder in dataFolders where Self.isInside(path, folder) {
            let isOpen = Self.openSubfolders.contains { path.hasPrefix(folder + "/" + $0 + "/") }
            return isOpen ? nil : .data
        }
        return apps.contains { Self.isInside(path, $0) } ? .app : nil
    }

    func placeMoved(with path: String) -> Place? {
        movableParents.contains(path) ? .data : place(of: path)
    }

    func placeHidden(byMountAt path: String) -> Place? {
        if dataFolders.contains(where: { Self.isInside($0, path) || Self.isInside(path, $0) }) { return .data }
        return apps.contains { Self.isInside($0, path) || Self.isInside(path, $0) } ? .app : nil
    }

    private static func isInside(_ path: String, _ folder: String) -> Bool {
        path == folder || path.hasPrefix(folder.hasSuffix("/") ? folder : folder + "/")
    }
}


enum ReferenceFileProtectionPolicy {
    static let updaterIDs = ["org.sparkle-project."]
    static let updaterToolID = "Autoupdate"
    static let finderID = "com.apple.finder"

    static func allows(_ process: CaptureProcess, changing place: ReferenceProtectedPlaces.Place, config: CaptureAccessConfig) -> Bool {
        if process.isHardenedRuntime, config.referenceIsOwn(process) { return true }
        if process.isPlatformBinary, process.pathIsExact {
            let itself = CaptureResponsible(path: process.path, isPlatformBinary: true, launchedByLaunchd: process.launchedByLaunchd,
                                            runsAsRoot: process.runsAsRoot)
            if itself.referenceIsDaemon { return true }
        }
        guard place == .app else { return false }
        if process.isPlatformBinary, process.signingID == finderID { return true }
        return isUpdater(process, ownTeamID: config.ownTeamID)
    }

    private static func isUpdater(_ process: CaptureProcess, ownTeamID: String?) -> Bool {
        guard let ownTeamID, process.teamID == ownTeamID, process.isHardenedRuntime, let id = process.signingID else { return false }
        return id == updaterToolID || id.hasPrefix(updaterToolID + "-") || updaterIDs.contains { id.hasPrefix($0) }
    }
}


enum ReferenceSecretOwner: Sendable, Hashable {
    case developer(team: String, ids: [String])
    case apple(ids: [String])

    func matches(_ process: CaptureProcess) -> Bool {
        switch self {
        case .developer(let team, let ids):
            guard process.teamID == team, process.isHardenedRuntime else { return false }
            return ids.isEmpty || ids.contains { process.signingID == $0 || process.signingID?.hasPrefix($0 + ".") == true }
        case .apple(let ids):
            return process.isPlatformBinary && process.signingID.map(ids.contains) == true
        }
    }
}

struct ReferenceSecretStore: Sendable, Hashable {
    let title: String
    let prefixes: [String]
    let owners: [ReferenceSecretOwner]
    var openPrefixes: [String] = []
    var openSuffixes: [String] = []

    func holds(_ path: String) -> Bool {
        prefixes.contains(where: path.hasPrefix) && !openPrefixes.contains(where: path.hasPrefix) && !openSuffixes.contains(where: path.hasSuffix)
    }

    func isInside(_ folder: String) -> Bool { prefixes.contains { $0.hasPrefix(folder + "/") } }
}

struct ReferenceSecretPlaces: Sendable, Hashable {
    let stores: [ReferenceSecretStore]
    let folders: [String]

    private struct Browser { let name, root, team: String; let ids: [String] }

    private static let chromium: [Browser] = [
        Browser(name: "Google Chrome", root: "Google/Chrome", team: "EQHXZ8M8AV", ids: ["com.google.Chrome"]),
        Browser(name: "Google Chrome Beta", root: "Google/Chrome Beta", team: "EQHXZ8M8AV", ids: ["com.google.Chrome"]),
        Browser(name: "Google Chrome Canary", root: "Google/Chrome Canary", team: "EQHXZ8M8AV", ids: ["com.google.Chrome"]),
        Browser(name: "Microsoft Edge", root: "Microsoft Edge", team: "UBF8T346G9", ids: ["com.microsoft.edgemac"]),
        Browser(name: "Brave", root: "BraveSoftware/Brave-Browser", team: "KL8N8XSYF4", ids: ["com.brave.Browser"]),
        Browser(name: "Vivaldi", root: "Vivaldi", team: "4XF3XNRN6Y", ids: ["com.vivaldi.Vivaldi"]),
        Browser(name: "Arc", root: "Arc/User Data", team: "S6N382Y83G", ids: ["company.thebrowser"]),
        Browser(name: "Opera", root: "com.operasoftware.Opera", team: "A2P9LX4JPN", ids: ["com.operasoftware"]),
        Browser(name: "Opera GX", root: "com.operasoftware.OperaGX", team: "A2P9LX4JPN", ids: ["com.operasoftware"]),
    ]
    private static let chromiumFiles = ["Login Data", "Cookies", "Network/Cookies", "Web Data"]
    private static let firefoxFiles = ["logins", "key4.db", "cookies.sqlite"]
    private static let ssh = ReferenceSecretOwner.apple(ids: ["com.apple.ssh", "com.apple.ssh-add", "com.apple.ssh-agent", "com.apple.ssh-keygen", "com.apple.scp",
                                                     "com.apple.sftp", "com.apple.sshd", "com.apple.sshd-session", "com.apple.sshd-auth"])

    init(homes: [String], children: (String) -> [String]) {
        var stores: [ReferenceSecretStore] = []
        for home in Set(homes.filter { $0.hasPrefix("/") && $0.count > 1 }).sorted() {
            let support = home + "/Library/Application Support/"
            for browser in Self.chromium {
                let root = support + browser.root
                let profiles = [root, root + "/Default"] + children(root).filter { $0.hasPrefix("Profile ") || $0 == "Guest Profile" }.sorted().map { root + "/" + $0 }
                stores.append(ReferenceSecretStore(title: "the passwords and cookies of \(browser.name)",
                                          prefixes: profiles.flatMap { profile in Self.chromiumFiles.map { profile + "/" + $0 } },
                                          owners: [.developer(team: browser.team, ids: browser.ids)]))
            }
            let firefox = support + "Firefox/Profiles"
            let profiles = children(firefox).sorted()
            if !profiles.isEmpty {
                stores.append(ReferenceSecretStore(title: "the passwords and cookies of Firefox",
                                          prefixes: profiles.flatMap { profile in Self.firefoxFiles.map { "\(firefox)/\(profile)/\($0)" } },
                                          owners: [.developer(team: "43AQ936H96", ids: ["org.mozilla"])]))
            }
            stores += [
                ReferenceSecretStore(title: "SSH keys", prefixes: [home + "/.ssh/"], owners: [Self.ssh],
                            openPrefixes: ["known_hosts", "config", "authorized_keys"].map { home + "/.ssh/" + $0 }, openSuffixes: [".pub", "/.DS_Store"]),
                ReferenceSecretStore(title: "keys for cloud services",
                            prefixes: [".aws/credentials", ".aws/sso/cache", ".aws/cli/cache", ".config/gcloud/credentials.db", ".config/gcloud/access_tokens.db",
                                       ".config/gcloud/application_default_credentials.json", ".config/gcloud/legacy_credentials", ".azure/msal_token_cache",
                                       ".azure/service_principal_entries", ".kube/config", ".netrc", ".git-credentials", ".config/gh/hosts.yml"].map { home + "/" + $0 },
                            owners: []),
                ReferenceSecretStore(title: "the messages of Signal", prefixes: [support + "Signal/config.json", support + "Signal/sql/"],
                            owners: [.developer(team: "U68MSDN6DR", ids: ["org.whispersystems"])]),
                ReferenceSecretStore(title: "the session of Discord", prefixes: [support + "discord/Local Storage/", support + "discord/Cookies"],
                            owners: [.developer(team: "53Q6R32WPB", ids: ["com.hnc.Discord"])]),
                ReferenceSecretStore(title: "the session of Slack", prefixes: ["Local Storage/", "Cookies", "storage/"].map { support + "Slack/" + $0 },
                            owners: [.developer(team: "BQR82RBBHL", ids: ["com.tinyspeck.slackmacgap"])]),
                ReferenceSecretStore(title: "the session of Telegram", prefixes: [support + "Telegram Desktop/tdata/key_data"],
                            owners: [.developer(team: "C67CF9S4VU", ids: [])]),
            ]
        }
        self.stores = stores
        var folders = Set<String>()
        for prefix in stores.flatMap(\.prefixes) {
            guard let home = homes.first(where: { prefix.hasPrefix($0 + "/") }) else { continue }
            var folder = (prefix.hasSuffix("/") ? String(prefix.dropLast()) : (prefix as NSString).deletingLastPathComponent)
            while folder.count > home.count { folders.insert(folder); folder = (folder as NSString).deletingLastPathComponent }
        }
        self.folders = folders.sorted()
    }

    func store(at path: String, takesFolder: Bool) -> ReferenceSecretStore? {
        stores.first { $0.holds(path) } ?? (takesFolder ? stores.first { $0.isInside(path) } : nil)
    }
}


enum ReferenceSecretPolicy {
    private static let systemAgents = ["com.apple.mdworker", "com.apple.mdworker_shared"]
    private static let scanner = "com.apple.XProtect"

    static func allows(_ process: CaptureProcess, reading store: ReferenceSecretStore, config: CaptureAccessConfig) -> Bool {
        if let rule = config.secretRules.first(where: { $0.referenceMatches(process) }) { return rule.allow }
        if store.owners.contains(where: { $0.matches(process) }) { return true }
        if process.isHardenedRuntime, config.referenceIsOwn(process) { return true }
        guard process.isPlatformBinary, process.launchedByLaunchd, process.pathIsExact else { return false }
        if CaptureResponsible(path: process.path, isPlatformBinary: true, launchedByLaunchd: true, runsAsRoot: process.runsAsRoot).referenceIsDaemon { return true }
        return process.signingID.map { systemAgents.contains($0) || $0.hasPrefix(scanner) } ?? false
    }
}


final class ReferenceProcessTree: @unchecked Sendable {
    static let maximumDepth = 16
    static let capacity = 16_384
    private static let launchHelper = "/usr/libexec/xpcproxy"

    private struct Node {
        var parent: ProcessKey?
        var program: StartedProgram
        var hasExecuted: Bool
        var hidden: [StartedProgram] = []
        var children: Set<ProcessKey> = []
        var sequence: UInt64
    }

    private let lock = NSLock()
    private var nodes: [ProcessKey: Node] = [:]
    private var sequence: UInt64 = 0

    init() {}

    func forked(_ child: ProcessKey, from parent: ProcessKey, running program: StartedProgram) {
        lock.withLock {
            if parent.pid > 1, nodes[parent] == nil { add(parent, parent: nil, program, hasExecuted: true) }
            add(child, parent: parent.pid > 1 ? parent : nil, program, hasExecuted: false)
        }
    }

    func executed(_ process: ProcessKey, _ program: StartedProgram) -> ProcessNews {
        lock.withLock {
            guard var node = nodes[process] else {
                add(process, parent: nil, program, hasExecuted: true)
                return ProcessNews()
            }
            let replaced = node.hasExecuted && node.program.path != Self.launchHelper && node.program != program ? node.program : nil
            node.program = program
            node.hasExecuted = true
            if let replaced { node.hidden = Self.joined([replaced], node.hidden) }
            nodes[process] = node
            return replaced == nil ? ProcessNews() : ProcessNews(origins: [.init(process: process, programs: node.hidden)])
        }
    }

    func exited(_ process: ProcessKey) -> ProcessNews {
        lock.withLock { remove(process) }
    }

    struct Running: Sendable, Hashable {
        var process: ProcessKey
        var parent: ProcessKey?
        var program: StartedProgram
        init(process: ProcessKey, parent: ProcessKey?, program: StartedProgram) { self.process = process; self.parent = parent; self.program = program }
    }

    func learned(_ running: [Running]) {
        lock.withLock {
            for found in running where nodes[found.process] == nil {
                add(found.process, parent: nil, found.program, hasExecuted: true)
            }
            for found in running {
                guard let parent = found.parent, parent != found.process, nodes[parent] != nil,
                      let node = nodes[found.process], node.parent == nil, node.hidden.isEmpty else { continue }
                nodes[found.process]?.parent = parent
                nodes[parent]?.children.insert(found.process)
            }
        }
    }

    func snapshot() -> [ProcessNews.Origin] {
        lock.withLock { nodes.filter { !$0.value.hidden.isEmpty }.map { .init(process: $0.key, programs: $0.value.hidden) } }
    }

    func removeAll() { lock.withLock { nodes.removeAll() } }
    var count: Int { lock.withLock { nodes.count } }

    private func add(_ process: ProcessKey, parent: ProcessKey?, _ program: StartedProgram, hasExecuted: Bool) {
        if nodes.count >= Self.capacity { evict() }
        sequence &+= 1
        nodes[process] = Node(parent: parent, program: program, hasExecuted: hasExecuted, sequence: sequence)
        if let parent { nodes[parent]?.children.insert(process) }
    }

    private func remove(_ process: ProcessKey) -> ProcessNews {
        guard let node = nodes.removeValue(forKey: process) else { return ProcessNews() }
        if let parent = node.parent { nodes[parent]?.children.remove(process) }
        var news = ProcessNews(ended: node.hidden.isEmpty ? [] : [process])
        guard !node.children.isEmpty else { return news }
        let line = Self.joined([node.program], node.hidden, above(node))
        for child in node.children {
            guard var orphan = nodes[child] else { continue }
            orphan.hidden = Self.joined(orphan.hidden, line)
            orphan.parent = nil
            nodes[child] = orphan
            news.origins.append(.init(process: child, programs: orphan.hidden))
        }
        return news
    }

    private func above(_ node: Node) -> [StartedProgram] {
        var line: [StartedProgram] = []
        var next = node.parent
        while let key = next, let parent = nodes[key], line.count < Self.maximumDepth {
            line.append(parent.program)
            line += parent.hidden
            next = parent.parent
        }
        return line
    }

    private static func joined(_ lists: [StartedProgram]...) -> [StartedProgram] {
        var seen = Set<StartedProgram>()
        return Array(lists.joined().filter { seen.insert($0).inserted }.prefix(maximumDepth))
    }

    private func evict() {
        let oldest = nodes.filter { $0.value.children.isEmpty }.sorted { $0.value.sequence < $1.value.sequence }.prefix(Self.capacity / 16)
        for key in oldest.map(\.key) { _ = remove(key) }
    }
}


final class ReferenceProcessBook: @unchecked Sendable {
    private static let capacity = 8_192
    private static let maximumSuspects = 256

    private let lock = NSLock()
    private var origins: [ProcessKey: [StartedProgram]] = [:]
    private var apps: [StartedProgram: ResponsibleApp] = [:]
    private var suspects: [SuspectProcess] = []
    private var cleared: Set<String> = []
    private var follows = false

    init() {}

    func apply(_ news: ProcessNews) {
        lock.withLock {
            if let follows = news.follows { self.follows = follows }
            if origins.count + news.origins.count > Self.capacity { origins.removeAll(); apps.removeAll() }
            for origin in news.origins { origins[origin.process] = origin.programs }
            for process in news.ended { origins[process] = nil }
            let known = Set(suspects.map(\.id))
            suspects = Array((suspects + news.suspects.filter { !known.contains($0.id) && !cleared.contains($0.id.uuidString) }).suffix(Self.maximumSuspects))
        }
    }

    func linkEnded() { lock.withLock { follows = false } }

    var isFollowing: Bool { lock.withLock { follows } }
    var hasSuspects: Bool { lock.withLock { !suspects.isEmpty } }

    func programs(before process: ProcessKey, check: (StartedProgram) -> ResponsibleApp) -> [ResponsibleApp] {
        let known = lock.withLock { origins[process] } ?? []
        return known.map { program in
            if let app = lock.withLock({ apps[program] }) { return app }
            let app = check(program)
            lock.withLock { apps[program] = app }
            return app
        }
    }

    func suspicion(of line: [ProcessKey], host: String, at now: Date) -> SuspectProcess? {
        guard let process = line.first else { return nil }
        return lock.withLock {
            suspects.removeAll { $0.referenceIsOver(at: now) }
            return suspects.last {
                ($0.process == process || ($0.reason == .readSecret && line.contains($0.process))) && !cleared.contains(Self.clearance($0, host))
            }
        }
    }

    func acknowledge(_ id: UUID, host: String) {
        lock.withLock {
            if cleared.count >= Self.capacity { cleared.removeAll() }
            if let read = suspects.first(where: { $0.id == id && $0.reason == .readSecret }) {
                cleared.insert(Self.clearance(read, host))
            } else {
                suspects.removeAll { $0.id == id }
                cleared.insert(id.uuidString)
            }
        }
    }

    private static func clearance(_ suspect: SuspectProcess, _ host: String) -> String {
        guard suspect.reason == .readSecret else { return suspect.id.uuidString }
        return "\(suspect.process)|\(suspect.program)|\(suspect.subject ?? "")|\(suspect.reader.map { "\($0)" } ?? "")|\(host)"
    }
}


enum ReferenceCaptureAccessPolicy {
    static func evaluate(_ process: CaptureProcess, config: CaptureAccessConfig) -> CaptureAccessVerdict {
        guard config.mode != .off else {
            return CaptureAccessVerdict(decision: .allow, reason: .off, wouldDeny: false, isNotable: false)
        }
        let enforcing = config.mode == .enforce
        if let rule = config.rules.first(where: { $0.referenceMatches(process) }) {
            let denies = !rule.allow
            return CaptureAccessVerdict(decision: denies && enforcing ? .deny : .allow, reason: .userRule,
                                        wouldDeny: denies && !enforcing, isNotable: denies)
        }
        if config.referenceIsOwn(process) {
            return CaptureAccessVerdict(decision: .allow, reason: .ownProgram, wouldDeny: false, isNotable: false)
        }
        if process.isPlatformBinary {
            switch trust(ofPlatformBinary: process, config: config) {
            case .own: return CaptureAccessVerdict(decision: .allow, reason: .ownProgram, wouldDeny: false, isNotable: false)
            case .system: return CaptureAccessVerdict(decision: .allow, reason: .platformBinary, wouldDeny: false, isNotable: false)
            case .untrusted:
                return CaptureAccessVerdict(decision: enforcing ? .deny : .allow, reason: .untrustedLauncher,
                                            wouldDeny: !enforcing, isNotable: true)
            }
        }
        return CaptureAccessVerdict(decision: enforcing ? .deny : .allow, reason: .unknownProgram, wouldDeny: !enforcing, isNotable: true)
    }
}

extension ReferenceCaptureAccessPolicy {
    enum PlatformTrust { case own, system, untrusted }

    static func trust(ofPlatformBinary process: CaptureProcess, config: CaptureAccessConfig) -> PlatformTrust {
        switch process.responsibility {
        case .itself:
            let selfResponsible = CaptureResponsible(path: process.path, isPlatformBinary: true,
                                                     launchedByLaunchd: process.launchedByLaunchd, runsAsRoot: process.runsAsRoot)
            return process.pathIsExact && selfResponsible.referenceIsDaemon ? .system : .untrusted
        case .other(let responsible):
            if config.referenceIsOwn(signingID: responsible.signingID, teamID: responsible.teamID) { return .own }
            return responsible.referenceIsDaemon && process.runsAsRoot ? .system : .untrusted
        case .unknown:
            return .untrusted
        }
    }
}


extension CaptureResponsible {
    var referenceIsDaemon: Bool {
        isPlatformBinary && launchedByLaunchd && runsAsRoot && !path.contains(".app/")
            && !Self.referenceRunsCommands.contains(path)
    }

    static let referenceRunsCommands: Set<String> = [
        "/usr/sbin/cron",
        "/usr/libexec/atrun",
        "/usr/sbin/sshd",
        "/usr/libexec/sshd-session",
        "/usr/libexec/sshd-keygen-wrapper",
        "/usr/libexec/tftpd",
        "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd",
    ]
}

extension CaptureAccessRule {
    func referenceMatches(_ process: CaptureProcess) -> Bool {
        guard signingID != nil || teamID != nil || path != nil else { return false }
        if let path, !process.pathIsExact || path != process.path { return false }
        if let teamID, teamID != process.teamID { return false }
        if let signingID {
            guard signingID == process.signingID else { return false }
            if teamID == nil, !process.isPlatformBinary { return false }
        }
        if allow, teamID != nil, path == nil, !process.isPlatformBinary, !process.isHardenedRuntime { return false }
        return true
    }

}

extension CaptureAccessConfig {
    func referenceIsOwn(_ process: CaptureProcess) -> Bool { referenceIsOwn(signingID: process.signingID, teamID: process.teamID) }

    func referenceIsOwn(signingID: String?, teamID: String?) -> Bool {
        guard let ownTeamID, teamID == ownTeamID, let id = signingID else { return false }
        return id == ownBundleID || id.hasPrefix(ownBundleID + ".")
    }
    func referenceWeakens(comparedTo old: CaptureAccessConfig) -> Bool {
        if mode.referenceStrictness < old.mode.referenceStrictness || protectionMode.referenceStrictness < old.protectionMode.referenceStrictness
            || secretsMode.referenceStrictness < old.secretsMode.referenceStrictness || (old.asksAfterSecretRead && !asksAfterSecretRead) { return true }
        return Self.referenceWeakens(rules, comparedTo: old.rules) || Self.referenceWeakens(secretRules, comparedTo: old.secretRules)
    }

    private static func referenceWeakens(_ rules: [CaptureAccessRule], comparedTo old: [CaptureAccessRule]) -> Bool {
        let oldContents = old.map(\.content), newContents = rules.map(\.content)
        let oldSet = Set(oldContents), newSet = Set(newContents)
        if newContents.contains(where: { $0.allow && !oldSet.contains($0) }) { return true }
        if oldContents.contains(where: { !$0.allow && !newSet.contains($0) }) { return true }
        func order(_ list: [CaptureAccessRule.Content]) -> [CaptureAccessRule.Content: Int] {
            var first: [CaptureAccessRule.Content: Int] = [:]
            for (index, content) in list.enumerated() where first[content] == nil { first[content] = index }
            return first
        }
        let before = order(oldContents), after = order(newContents)
        for deny in oldSet where !deny.allow {
            for allow in oldSet where allow.allow {
                guard let d0 = before[deny], let a0 = before[allow], let d1 = after[deny], let a1 = after[allow] else { continue }
                if d0 < a0, a1 < d1 { return true }
            }
        }
        return false
    }
}



extension CaptureAccessMode {
    var referenceStrictness: Int {
        switch self {
        case .off: 0
        case .monitor: 1
        case .enforce: 2
        }
    }
}

extension SuspectProcess { func referenceIsOver(at now: Date) -> Bool { reason == .readSecret && now.timeIntervalSince(at) > Self.secretWindow } }

extension CaptureAccessConfig {
    func referenceApplies(_ rule: CaptureAccessRule, asListedIn listed: [CaptureAccessRule],
                        of list: KeyPath<CaptureAccessConfig, [CaptureAccessRule]> = \.rules) -> Bool {
        let rules = self[keyPath: list]
        guard let here = rules.firstIndex(where: { $0.content == rule.content }) else { return false }
        let aheadInList = Set((listed.firstIndex { $0.content == rule.content }.map { listed[..<$0] } ?? [])
            .map(\.content))
        return rules[..<here].allSatisfy { $0.allow == rule.allow || aheadInList.contains($0.content) }
    }

}
