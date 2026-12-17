import SwiftUI
import ENGFCore

public struct RootView: View {
    @Environment(AppModel.self) private var model

    public init() {}

    public var body: some View {
        @Bindable var model = model
        NavigationSplitView {
            SidebarView()
                .navigationSplitViewColumnWidth(min: 210, ideal: 232, max: 300)
        } detail: {
            Group {
                if model.isLoaded {
                    RouteContent(route: model.route)
                        .modifier(RouteSearch(route: model.route))
                } else {
                    ProgressView("Loading…").frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .fixedColumnMinimum()
        }
        .hiddenWhileLocked()
        .safeAreaInset(edge: .top, spacing: 0) { RevertWindowBanner() }
        .frame(minWidth: 1100, minHeight: 700)
        .onChange(of: model.finishedRecording, initial: true) { _, report in
            guard let report else { return }
            Task {
                model.finishedRecording = nil
                if let error = RecordingExport.save(report) { model.lastError = error }
            }
        }
        .sheet(isPresented: Binding(get: { model.isLoaded && model.lastError == nil && !model.appleServicesOfferPending
                                           && !model.settings.hasCompletedOnboarding },
                                    set: { shown in if !shown { model.updateSettings { $0.hasCompletedOnboarding = true } } })) {
            OnboardingSheet()
        }
        .sheet(isPresented: Binding(get: { model.isLoaded && model.lastError == nil && model.settings.hasCompletedOnboarding
                                           && model.isLearningReviewShown },
                                    set: { model.isLearningReviewShown = $0 })) {
            LearningReviewSheet()
        }
        .sheet(item: Binding(get: { model.isLoaded && model.settings.hasCompletedOnboarding ? model.unknownNetworkQuestion : nil },
                             set: { if $0 == nil && model.unknownNetworkQuestion != nil { model.answerUnknownNetwork(nil) } })) { question in
            UnknownNetworkSheet(question: question)
        }
        .sheet(isPresented: Binding(get: { model.isProblemReportShown }, set: { model.isProblemReportShown = $0 })) {
            ProblemReportSheet()
        }
        .sheet(isPresented: Binding(get: { model.blocklistSubscribeRequested }, set: { model.blocklistSubscribeRequested = $0 })) {
            BlocklistSubscribeSheet(onSubscribed: { id in model.selectedBlocklistID = id })
        }
        .alert("Allow Apple services?", isPresented: Binding(get: { model.isLoaded && model.lastError == nil && model.appleServicesOfferPending },
                                                             set: { if !$0 && model.appleServicesOfferPending { model.declineAppleServicesOffer() } })) {
            Button("Allow Apple Services") { model.acceptAppleServicesOffer() }
            Button("Don’t Allow", role: .cancel) { model.declineAppleServicesOffer() }
        } message: {
            Text("macOS connects in the background for iCloud, push notifications, time and software update. eNGF can allow Apple and iCloud domains for any app, and DNS lookups by macOS, with built-in rule groups that you can turn off in Rules. Other servers still follow your mode.")
        }
        .alert("Block known trackers?", isPresented: Binding(get: { model.isLoaded && model.lastError == nil && !model.appleServicesOfferPending && model.trackerListOfferPending
                                                                  && model.settings.hasCompletedOnboarding },
                                                             set: { if !$0 && model.trackerListOfferPending { model.declineTrackerListOffer() } })) {
            Button("Block Trackers") { model.acceptTrackerListOffer() }
            Button("Not Now", role: .cancel) { model.declineTrackerListOffer() }
        } message: {
            Text("eNGF includes a list of known analytics, advertising and crash reporting servers. Turning it on blocks them for every app. Sign-in, update, payment and AI services are never on it. You can turn it off in Blocklists or Settings, and allow single servers as exceptions.")
        }
        .task { await model.start() }
    }
}

struct RouteContent: View {
    @Environment(AppModel.self) private var model
    let route: Route
    var body: some View {
        switch route {
        case .networkMonitor: NetworkMonitorScreen()
        case .logs: LogsScreen()
        case .networkTools: NetworkToolsView(tool: model.networkTool)
        case .traffic: TrafficScreen()
        case .map: MapScreen()
        case .alerts: AlertsScreen()
        case .rules: RulesScreen()
        case .applications: ApplicationsScreen()
        case .hostGroups: HostGroupsScreen()
        case .portGroups: PortGroupsScreen()
        case .schedules: SchedulesScreen()
        case .hosts: HostsScreen()
        case .profiles: ProfilesScreen()
        case .blocklists: BlocklistsScreen()
        case .services: ServicesScreen()
        case .detections: DetectionsScreen()
        case .incidents: IncidentsScreen()
        case .localServices: LocalServicesScreen()
        case .trackers: TrackersScreen()
        case .configOverview: ConfigurationOverviewScreen()
        }
    }
}

struct RouteSearch: ViewModifier {
    @Environment(AppModel.self) private var model
    @FocusState private var focused: Bool
    let route: Route

    private var searchesConnections: Bool { route.searchesConnections || route == .logs && model.logCategory.connectionPreset != nil }
    private var fields: [ConnectionQuery.Field] { route == .logs ? AppModel.logSearchFields : AppModel.searchFields }

    func body(content: Content) -> some View {
        @Bindable var model = model
        if let prompt = route.searchPrompt {
            content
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
                .searchFocused($focused)
                .onChange(of: model.searchFocusToken) { focused = true }
                .modifier(SearchTabCompletion(isActive: focused && searchesConnections) {
                    model.acceptFirstSearchCompletion(in: fields)
                })
        } else {
            content
        }
    }
}

private struct RuleSearchScopes: ViewModifier {
    @Environment(AppModel.self) private var model
    let isShown: Bool

    func body(content: Content) -> some View {
        @Bindable var model = model
        if isShown {
            content.searchScopes($model.ruleSearchScope) {
                ForEach(RuleSearchScope.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        } else {
            content
        }
    }
}

#Preview("Root") {
    RootView().environment(AppModel.preview).frame(width: 1280, height: 800)
}
