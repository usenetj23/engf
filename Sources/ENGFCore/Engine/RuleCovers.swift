import Foundation

extension LiveSetup {
    public static func covers(of rules: [Rule], missingIn order: [UUID], anew: Set<UUID> = [], hostGroups: [HostGroup]) -> Covers {
        let known = Set(order)
        let missing = rules.indices.filter { !known.contains(rules[$0].id) || anew.contains(rules[$0].id) }
        guard !missing.isEmpty else { return [:] }
        let analysis = RuleAnalysis(rules), table = FoldingTable(rules, hostGroups: hostGroups)
        return Dictionary(missing.map { narrow in
            let covering = rules.indices.filter { broad in
                broad != narrow && rules[broad].isEnabled
                    && (analysis.includes(broad, narrow) || table.hides(broad, narrow, analysis))
            }
            return (rules[narrow].id, covering.map { rules[$0].id })
        }, uniquingKeysWith: { first, _ in first })
    }
}
