import SwiftUI
import ENGFCore

struct AppDecisionRequest: Identifiable, Hashable {
    var id = UUID()
    var app: AppIdentity
    var action: RuleAction
}

enum DecisionText {
    private static func verb(_ request: AppDecisionRequest) -> String { request.action == .deny ? "Deny" : "Allow" }

    static func title(_ request: AppDecisionRequest) -> String {
        "\(verb(request)) all connections from \(request.app.name)?"
    }

    static func button(_ request: AppDecisionRequest) -> String { "\(verb(request)) \(request.app.name)" }

    static func message(_ request: AppDecisionRequest, model: AppModel) -> String {
        let condition = model.appWideCondition(for: request.app, action: request.action)
        let title = Rule(action: request.action, condition: condition, groupID: model.defaultGroup?.id ?? UUID()).title()
        let covered = request.action == .deny
            ? "outgoing and incoming connections"
            : "outgoing connections (incoming connections still follow your profile)"
        let change = model.appWideRule(for: request.app, action: request.action) == nil
            ? "This adds the rule “\(title)” for \(covered). "
            : "This updates your existing rule for \(request.app.name) to “\(title)” and turns it on. "
        return change + "Rules that name a specific server or port still take precedence over it."
    }
}

extension View {
    func appWideDecisionDialog(_ request: Binding<AppDecisionRequest?>, model: AppModel) -> some View {
        let shown = Binding(get: { request.wrappedValue != nil }, set: { if !$0 { request.wrappedValue = nil } })
        return confirmationDialog(request.wrappedValue.map(DecisionText.title) ?? "", isPresented: shown,
                                  titleVisibility: .visible, presenting: request.wrappedValue) { pending in
            Button(DecisionText.button(pending), role: pending.action == .deny ? .destructive : nil) {
                model.setAppWideDecision(pending.action, for: pending.app)
            }
            Button("Cancel", role: .cancel) {}
        } message: { pending in
            Text(DecisionText.message(pending, model: model))
        }
    }
}
