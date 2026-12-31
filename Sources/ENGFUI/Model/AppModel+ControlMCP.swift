import Foundation
import ENGFCore

extension AppModel {
    func controlMCP(_ request: ControlRequest, from caller: ControlCaller?) async -> ControlResponse {
        await answerMCP(request, from: caller).forAIApp
    }

    private func answerMCP(_ request: ControlRequest, from caller: ControlCaller?) async -> ControlResponse {
        guard let inner = request.insideMCP else {
            return controlRefusal(of: request, by: .aiApp) ?? Self.controlReply(ControlFailure.usage("That is not a command AI apps may use."))
        }
        if let refusal = controlRefusal(of: inner, by: .aiApp) { return refusal }
        if inner.command == .operation { return await controlOperate(inner, from: caller, by: .aiApp) }
        do {
            if let refusal = try await controlApproval(of: inner, short: nil, from: caller, by: .aiApp, refusal: { controlRefusal(of: inner, by: .aiApp) }) { return refusal }
        } catch {
            return Self.controlReply(error as? ControlFailure ?? ControlFailure(message: error.localizedDescription))
        }
        return await runControl(inner, from: caller, by: .aiApp)
    }

    func controlMCPQuestion(_ request: ControlRequest, short: [Rule]?) throws -> ControlQuestion? {
        try Localization.$taskLanguage.withValue(nil) {
            guard var question = try mcpChange(MCPQuestion(request, rules: short?.count ?? 0), short: short ?? []) else { return nil }
            question.details = try Self.controlLines(question.details)
            question.origin = .aiApp
            return question
        }
    }

    private func mcpChange(_ asked: MCPQuestion, short: [Rule]) throws -> ControlQuestion? {
        switch asked {
        case .none: return nil
        case .block(let target, let seconds):
            guard let time = AlertDecision.Remember.allCases.first(where: { $0.duration == TimeInterval(seconds) }), let phrase = RuleSentence.duration(time)
            else { throw Self.cannotShow() }
            let made = Rule(action: .deny, condition: RuleCondition(server: serverMatcher(for: target)), groupID: UUID())
            return ControlQuestion(change: tr("Block a server."), details: controlRuleLines([made], isNamed: false, lifetimePhrase: phrase))
        case .addRules: return ControlQuestion(change: tr("Add rules: \(short.count)"), details: controlRuleLines(short, isComplete: true))
        case .turnOn(let name): return ControlQuestion(change: tr("Turn on a rule."), details: try mcpRule(name, asked))
        case .turnOff(let name): return ControlQuestion(change: tr("Turn off a rule."), details: try mcpRule(name, asked))
        case .delete(let name): return ControlQuestion(change: tr("Delete a rule."), details: try mcpRule(name, asked))
        case .cannotShow: throw Self.cannotShow()
        }
    }

    private func mcpRule(_ name: String, _ asked: MCPQuestion) throws -> [String] {
        let rule = try controlFind(rules, name, "rule", name: \.name)
        switch asked.pointless(isOn: rule.isEnabled, isBuiltIn: BuiltInRules.isBuiltIn(ruleID: rule.id)) {
        case .no: return controlRuleLines([rule], isComplete: true)
        case .alreadyOn: throw ControlFailure(message: "The rule is already on. Nothing was changed.")
        case .alreadyOff: throw ControlFailure(message: "The rule is already off. Nothing was changed.")
        case .builtIn: throw ControlFailure(message: "The rule is built in and cannot be deleted.")
        }
    }
}
