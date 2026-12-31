import Foundation

struct ExplanationAdvice {
    private(set) var isAnswered = false
    var changedSince: String?
    var texts: [String] = []
    var commands: [String] = []

    enum Case {
        case recorded(LogEntry)
        case whatIf
    }

    init(_ told: ToldReason, _ result: ConnectionExplanation, _ kind: Case, appKey: String, gaveWay: Rule?,
         configuration: RuleEngine.Configuration, namesCommands: Bool) {
        let rule = result.rule.flatMap { facts in configuration.rules.first { $0.id == facts.id } }
        guard var answer = ControlLibrary.advice.ask({ wire in
            wire.byte(told.source.wireCode)
            wire.byte(told.basis.wireCode)
            wire.action(told.action)
            for text in [result.reason, result.app, appKey, result.host, result.address] { wire.exactText(text) }
            wire.number(result.port)
            wire.flag(result.direction == .outgoing)
            wire.optional(result.rule) { wire, facts in
                wire.exactText(facts.id.uuidString)
                wire.exactText(facts.name.isEmpty ? facts.sentence : facts.name)
                wire.flag(facts.exists)
                wire.flag(!facts.isEnabled)
                if case .recorded(let entry) = kind { wire.flag(rule?.modifiedAt.map { $0 > entry.at } ?? false) } else { wire.flag(false) }
                wire.flag(!told.reason.hasSuffix(facts.sentence))
            }
            wire.optional(told.list?.name) { $0.exactText($1) }
            wire.optional(told.list?.entry) { $0.exactText($1) }
            wire.optional(told.list.flatMap { list in configuration.blocklists.first { $0.name == list.name } }) { wire, list in
                wire.flag(list.isEnabled)
                wire.flag(list.isReportOnly)
                wire.flag(list.entries.contains { $0.value == told.list?.entry })
            }
            wire.number(UInt32(clamping: configuration.alertTimeout))
            wire.flag(configuration.allowUnanswered)
            wire.flag(rule?.isPriority ?? false)
            wire.flag(configuration.order != nil)
            wire.flag(namesCommands)
            if case .recorded(let entry) = kind {
                wire.flag(true)
                wire.action(entry.action)
                wire.optional(result.today) { wire, today in
                    wire.action(today.decision)
                    wire.byte(today.source.wireCode)
                    wire.exactText(today.reason)
                }
            } else {
                wire.flag(false)
            }
            wire.optional(gaveWay) { $0.exactText($1.storedTitle(appGroups: configuration.appGroups)) }
        }), let changedSince = answer.optionalText(), let texts = answer.list({ $0.text() }), let commands = answer.list({ $0.text() }) else { return }
        (isAnswered, self.changedSince, self.texts, self.commands) = (true, changedSince, texts, commands)
    }
}
