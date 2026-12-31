import SwiftUI
import ENGFCore

public struct LogsView: View {
    @Environment(AppModel.self) private var model
    @State private var category = LogCategory.all
    @State private var scope = LogScope()

    public init() {}

    public var body: some View {
        NavigationSplitView {
            List(LogCategory.listed(features: model.features, current: category), selection: Binding<LogCategory?>(get: { category }, set: { category = $0 ?? category })) { category in
                Label(category.title, systemImage: category.symbol).tag(category)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 190, max: 260)
        } detail: {
            LogTopicView(category: category, scope: $scope)
                .fixedColumnMinimum()
                .searchable(text: $scope.search, prompt: category.searchPrompt)
                .searchSuggestions {
                    if category.connectionPreset != nil { ConnectionSearchSuggestions(text: scope.search, fields: AppModel.logSearchFields) }
                }
        }
        .frame(minWidth: 900, minHeight: 480)
        .onAppear(perform: takeRequest)
        .onChange(of: model.requestedLogCategory) { takeRequest() }
        .hiddenWhileLocked()
    }

    private func takeRequest() {
        guard let requested = model.requestedLogCategory else { return }
        category = requested
        model.requestedLogCategory = nil
    }
}

struct LogTopicView: View {
    let category: LogCategory
    @Binding var scope: LogScope

    var body: some View {
        detail
            .navigationTitle(category.title)
            .toolbar { toolbar }
    }

    @ViewBuilder private var detail: some View {
        Group {
            if let preset = category.connectionPreset {
                ConnectionLogTable(scope: $scope, preset: preset)
            } else if category == .dns {
                DNSLogView(search: scope.search, refresh: scope.refresh)
            } else {
                LogEventsView(category: category, scope: $scope)
            }
        }
        .id(category)
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup {
            if category.connectionPreset != nil { ViewScopeButton() }
            if category.usesRange {
                Picker(tr("Range##time"), selection: $scope.range) {
                    ForEach(LogRange.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                if scope.range == .custom { TimeSpanButton(span: $scope.span) }
            }
            Button(tr("Refresh"), systemImage: "arrow.clockwise") { scope.refresh += 1 }
                .keyboardShortcut("r", modifiers: .command)
                .help(tr("Read the log again"))
        }
    }
}

struct LogsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var scope = LogScope()

    var body: some View {
        LogTopicView(category: model.logCategory, scope: $scope)
            .navigationSubtitle(tr("Logs"))
            .onChange(of: model.searchText, initial: true) { _, text in scope.search = text }
    }
}
