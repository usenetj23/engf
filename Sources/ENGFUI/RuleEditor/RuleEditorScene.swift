import SwiftUI

public struct RuleEditorWindow: View {
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(AppModel.self) private var model

    public init() {}

    public var body: some View {
        editor
            .hiddenWhileLocked()
            .containerBackground(.regularMaterial, for: .window)
            .onAppear(perform: closeWithoutRequest)
            .onChange(of: model.ruleEditorRequest == nil) { closeWithoutRequest() }
            .onDisappear(perform: model.dismissRuleEditor)
    }

    @ViewBuilder private var editor: some View {
        if let request = model.ruleEditorRequest {
            RuleEditorForm(request: request)
                .id(request.id)
                .navigationTitle(request.title)
                .navigationSubtitle(request.context ?? "")
        }
    }

    private func closeWithoutRequest() {
        if model.ruleEditorRequest == nil { dismissWindow() }
    }
}
