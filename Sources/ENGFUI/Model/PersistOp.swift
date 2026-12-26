import Foundation
import ENGFCore

struct QueuedWrite: Sendable {
    let op: PersistOp
    let generation: Int
}

enum PersistOp: Sendable {
    case rules([Rule]), deleteRules([UUID])
    case rulesWithLists([Rule], deleting: [UUID], settings: [String: String])
    case groups([RuleGroup])
    case appGroups([AppGroup]), deleteAppGroup(UUID)
    case profiles([Profile]), deleteProfile(UUID)
    case blocklist(Blocklist, withEntries: Bool), deleteBlocklist(UUID)
    case connections([Connection])
    case log([LogEntry])
    case logRoute(RouteOutcome, appID: String, host: String, transport: TransportProtocol, direction: TrafficDirection, port: UInt16, since: Date)
    case traffic([TrafficLedger.Row])
    case flowTraffic([FlowTraffic.Row])
    case pruneFlowTraffic([TrafficResolution: Int])
    case apps([AppIdentity])
    case setting(String, String)
    case appSettings(AppSettings)
    case compact
    case evidence(FindingEvidence, retentionDays: Int, keys: any VaultKeyProvider)
    case tlsPosture([TlsPostureLedger.Row], now: Date)
    case pruneEvidence(now: Date, retentionDays: Int)
    case clearEvidence
    case clearHistory
    case deleteHistory([Connection])
    case prune(now: Date, retentionDays: Int, cutoffs: [TrafficResolution: Int], rolledUp: [TrafficLedger.Row])
    case replaceRules(groups: [RuleGroup], rules: [Rule], settings: [String: String])
    case ruleGroup(RuleGroupWrite)
    case barrier(CheckedContinuation<Void, Never>)

    var changesSetup: Bool {
        switch self {
        case .groups, .appGroups, .deleteAppGroup, .deleteProfile, .deleteBlocklist, .deleteRules, .rulesWithLists, .replaceRules, .ruleGroup: true
        case .setting(let key, _): Self.setupKeys.contains(key)
        default: false
        }
    }

    var retryKind: String? {
        switch self {
        case .log: "log"
        case .connections: "connections"
        case .traffic: "traffic"
        case .flowTraffic: "flowTraffic"
        case .rules: "rules"
        case .rulesWithLists: "rulesWithLists"
        case .blocklist(_, withEntries: false): "blocklist"
        default: nil
        }
    }

    var settingKey: String? {
        switch self {
        case .appSettings: StoreKey.appSettings
        case .setting(let key, _): key
        case .rulesWithLists: StoreKey.hostGroups
        default: nil
        }
    }

    static let setupKeys = Set(SettingsBackup.keys + ConfigurationFingerprint.protectionKeys).subtracting([StoreKey.activeProfileID])

    func apply(to store: Store) async throws {
        switch self {
        case .rules(let r): try await store.save(rules: r)
        case .deleteRules(let ids): try await store.deleteRules(ids: ids)
        case .rulesWithLists(let r, let ids, let lists): try await store.save(rules: r, deleting: ids, settings: lists)
        case .groups(let g): try await store.save(groups: g)
        case .appGroups(let g): try await store.save(appGroups: g)
        case .deleteAppGroup(let id): try await store.deleteAppGroup(id: id)
        case .profiles(let p): try await store.save(profiles: p)
        case .deleteProfile(let id): try await store.deleteProfile(id: id)
        case .blocklist(let b, let withEntries): try await store.save(blocklist: b, replacingEntries: withEntries)
        case .deleteBlocklist(let id): try await store.deleteBlocklist(id: id)
        case .connections(let c): try await store.save(connections: c)
        case .log(let entries): try await store.append(log: entries)
        case .logRoute(let o, let app, let host, let transport, let direction, let port, let since):
            try await store.setRoute(o, appID: app, host: host, transport: transport, direction: direction, port: port, since: since)
        case .traffic(let rows): try await store.save(trafficRows: rows)
        case .flowTraffic(let rows): try await store.save(flowRows: rows)
        case .pruneFlowTraffic(let cutoffs): try await store.pruneFlowRows(before: cutoffs)
        case .apps(let a): try await store.saveApps(a)
        case .setting(let k, let v): try await store.setSetting(k, v)
        case .appSettings(let s): try await store.saveAppSettings(s)
        case .compact: try await store.compact()
        case .evidence(let found, let days, let keys):
            guard let key = keys.key(), let sealed = EvidenceVault.seal(found, with: key) else { break }
            try await store.save(evidence: sealed, id: found.id, findingID: found.findingID, at: found.at, now: Date(), retentionDays: days)
        case .tlsPosture(let rows, let now): try await store.save(tlsPosture: rows, now: now)
        case .pruneEvidence(let now, let days): try await store.pruneEvidence(now: now, retentionDays: days)
        case .clearEvidence: try await store.deleteAllEvidence()
        case .clearHistory: try await store.clearHistory()
        case .deleteHistory(let c): try await store.deleteHistory(of: c)
        case .prune(let now, let days, let cutoffs, let rolled): try await store.pruneHistory(now: now, connectionRetentionDays: days, ledgerCutoffs: cutoffs, rolledUp: rolled)
        case .replaceRules(let g, let r, let s): try await store.replaceRules(groups: g, rules: r, settings: s)
        case .ruleGroup(let update): try await store.apply(update)
        case .barrier(let c): c.resume()
        }
    }
}
