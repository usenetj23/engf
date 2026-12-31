import Foundation
import ENGFCore

public struct OpenSnitchImportSummary: Sendable, Equatable {
    public var added: Int
    public var duplicates: Int
    public var skipped: [OpenSnitchImport.Skipped]
}

extension AppModel {
    public static let openSnitchGroupName = OwnGroupName.openSnitch.rawValue

    @discardableResult
    public func importOpenSnitchRules(from documents: [Data]) -> OpenSnitchImportSummary {
        let existing = groups.first { $0.name == Self.openSnitchGroupName }
        let probe = OpenSnitchImport.convert(documents, groupID: existing?.id ?? UUID())
        let known = Set(rules.map { RuleKey(condition: $0.condition, action: $0.action) })
        var seen = known
        let fresh = probe.rules.filter { seen.insert(RuleKey(condition: $0.condition, action: $0.action)).inserted }
        guard !fresh.isEmpty else {
            return OpenSnitchImportSummary(added: 0, duplicates: probe.rules.count, skipped: probe.skipped)
        }
        do { try requireRoom(for: fresh.count) } catch {
            fail(tr("Can’t add the rules"), error.localizedDescription)
            return OpenSnitchImportSummary(added: 0, duplicates: probe.rules.count - fresh.count, skipped: probe.skipped)
        }
        let group = existing ?? addGroup(name: Self.openSnitchGroupName)
        var added: [Rule] = []
        for var rule in fresh {
            rule.groupID = group.id
            if let issue = validate(rule).first { fail(tr("Can’t create the rule"), issue); continue }
            added.append(rule)
        }
        do { added = try bringRules(added) } catch {
            fail(tr("Can’t add the rules"), error.localizedDescription)
            added = []
        }
        if !added.isEmpty {
            clearSyncDeletions(for: added.map(\.id))
            persist(.rules(added))
            pushConfiguration()
        }
        return OpenSnitchImportSummary(added: added.count, duplicates: probe.rules.count - fresh.count, skipped: probe.skipped)
    }

    private struct RuleKey: Hashable {
        var condition: RuleCondition
        var action: RuleAction
    }
}
