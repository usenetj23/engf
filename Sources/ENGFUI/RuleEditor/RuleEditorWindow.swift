import SwiftUI

public struct RuleEditorWindow: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismissWindow) private var dismissWindow

    public init() {}

    public var body: some View {
        Group {
            if let request = model.ruleEditorRequest {
                RuleEditorForm(request: request).id(request.id)
                    .navigationTitle(request.title)
                    .navigationSubtitle(request.context ?? "")
            }
        }
        .hiddenWhileLocked()
        .containerBackground(.regularMaterial, for: .window)
        .onAppear { if model.ruleEditorRequest == nil { dismissWindow() } }
        .onChange(of: model.ruleEditorRequest == nil) { _, cleared in if cleared { dismissWindow() } }
        .onDisappear { model.dismissRuleEditor() }
    }
}
