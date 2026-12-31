import ENGFCore
import Foundation

struct RestoreQuestion: Encodable {
    var here: String
    var switched: Bool, switching: Bool
    var takesEverything: Bool
    var bound: [UUID]
    var file: AppSettings, taken: AppSettings
    var mine: Setup, theirs: Setup

    struct List: Encodable {
        var id: UUID, name: String, source: BlocklistSource, scope: BlocklistScope, isEnabled: Bool, machineID: String?

        init(_ list: Blocklist) { (id, name, source, scope, isEnabled, machineID) = (list.id, list.name, list.source, list.scope, list.isEnabled, list.machineID) }
    }

    struct RuleKind: Encodable, Hashable {
        var groupID: UUID, action: RuleAction, isEnabled: Bool
    }

    struct Setup: Encodable {
        var active: UUID?
        var profiles: [Profile], schedules: [Schedule], sections: [RuleSeparator], groups: [RuleGroup], lists: [List]
        var rules: Set<RuleKind>, ruleIDs: [UUID]
        var hasOrder: Bool
        var alertRules: [CustomAlertRule], answers: [String: DetectionPolicy], hosts: [HostsProfile]
    }

    func answer() -> [String]? {
        guard let question = try? JSONEncoder().encode(self) else { return nil }
        return RestoreFinding.found(question)
    }
}

extension RestoreQuestion.Setup {
    init(_ model: AppModel) {
        self.init(active: model.activeProfileID, profiles: model.profiles, schedules: model.schedules, sections: model.ruleSeparators, groups: model.groups,
                  lists: model.blocklists.map(RestoreQuestion.List.init), rules: [], ruleIDs: model.rules.map(\.id), hasOrder: model.evaluationOrder != nil,
                  alertRules: model.customRules.rules, answers: model.detectionPolicies, hosts: model.hostsProfiles)
    }

    init(_ backup: SettingsBackup, profiles: [Profile], active: UUID?) {
        func stored<Value: Decodable>(_ type: Value.Type, _ key: String) -> Value? {
            backup.values[key].flatMap { try? JSONDecoder().decode(type, from: Data($0.utf8)) }
        }
        self.init(active: active, profiles: profiles, schedules: stored([Schedule].self, StoreKey.schedules) ?? [], sections: stored([RuleSeparator].self, StoreKey.ruleSeparators) ?? [],
                  groups: backup.groups, lists: backup.blocklists.map(RestoreQuestion.List.init),
                  rules: Set(backup.rules.map { RestoreQuestion.RuleKind(groupID: $0.groupID, action: $0.action, isEnabled: $0.isEnabled) }), ruleIDs: [],
                  hasOrder: stored([UUID].self, StoreKey.evaluationOrder) != nil, alertRules: backup.values[StoreKey.customAlertRules].map { CustomAlertRuleJSON.importRules($0).0 } ?? [],
                  answers: stored([String: DetectionPolicy].self, StoreKey.detectionPolicies) ?? [:], hosts: stored([HostsProfile].self, StoreKey.hostsProfiles) ?? [])
    }
}
