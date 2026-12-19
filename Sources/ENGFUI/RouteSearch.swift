import SwiftUI
import ENGFCore

struct RouteSearch: ViewModifier {
    @Environment(AppModel.self) private var model
    @FocusState private var isFocused: Bool
    let route: Route

    private var searchesConnections: Bool { route.searchesConnections || route == .logs && model.logCategory.connectionPreset != nil }
    private var fields: [ConnectionQuery.Field] { route == .logs ? AppModel.logSearchFields : AppModel.searchFields }

    @ViewBuilder func body(content: Content) -> some View {
        if let prompt = route.searchPrompt {
            searchable(content, prompt: prompt)
        } else {
            content
        }
    }

    private func searchable(_ content: Content, prompt: String) -> some View {
        @Bindable var model = model
        return content
            .searchable(text: $model.searchText, prompt: prompt)
            .searchSuggestions {
                if route == .applications, model.searchText.isEmpty {
                    ForEach(model.appGroups) { group in
                        Label(group.name, systemImage: "square.stack.3d.up").searchCompletion(group.name)
                    }
                }
                if searchesConnections { ConnectionSearchSuggestions(text: model.searchText, fields: fields, offersSaved: route == .networkMonitor) }
            }
            .modifier(RuleSearchScopes(isShown: route == .rules))
            .searchFocused($isFocused)
            .onChange(of: model.searchFocusToken) { isFocused = true }
            .modifier(SearchTabCompletion(isActive: isFocused && searchesConnections) {
                model.acceptFirstSearchCompletion(in: fields)
            })
    }
}

private struct RuleSearchScopes: ViewModifier {
    @Environment(AppModel.self) private var model
    let isShown: Bool

    @ViewBuilder func body(content: Content) -> some View {
        if isShown {
            @Bindable var model = model
            content.searchScopes($model.ruleSearchScope) {
                ForEach(RuleSearchScope.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        } else {
            content
        }
    }
}
