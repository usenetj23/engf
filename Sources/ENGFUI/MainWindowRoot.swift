import SwiftUI
import ENGFCore

public struct RootView: View {
    @Environment(AppModel.self) private var model

    public init() {}

    public var body: some View {
        NavigationSplitView {
            SidebarView().navigationSplitViewColumnWidth(min: SidebarFooter.minimumWidth, ideal: 232, max: 300)
        } detail: {
            VStack(spacing: 0) {
                RevertWindowBanner()
                FilterRulesBanner()
                detail.fixedColumnMinimum()
            }
        }
        .hiddenWhileLocked()
        .safeAreaInset(edge: .top, spacing: 0) { if model.isContentHidden { RevertWindowBanner() } }
        .frame(minWidth: 1100, minHeight: 700)
        .onChange(of: model.finishedRecording, initial: true) { _, report in
            guard let report else { return }
            Task {
                model.finishedRecording = nil
                if let error = RecordingExport.save(report) { model.lastError = error }
            }
        }
        .modifier(MainWindowSheets())
        .modifier(FirstRunOffers())
        .task { await model.start() }
    }

    @ViewBuilder private var detail: some View {
        if model.isLoaded {
            RouteContent(route: model.route).modifier(RouteSearch(route: model.route))
        } else {
            ProgressView(tr("Loading…")).frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}

private struct MainWindowSheets: ViewModifier {
    @Environment(AppModel.self) private var model

    func body(content: Content) -> some View {
        content
            .sheet(isPresented: Binding(get: { model.isLoaded && model.lastError == nil && !model.appleServicesOfferPending
                                               && !model.settings.hasCompletedOnboarding && !model.storeUnreadable },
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
            .networkObjectSheet(Bindable(model).networkObjectRequest)
            .sheet(isPresented: Binding(get: { model.isProblemReportShown }, set: { model.isProblemReportShown = $0 })) {
                ProblemReportSheet()
            }
            .sheet(isPresented: Binding(get: { model.blocklistSubscribeRequested }, set: { model.blocklistSubscribeRequested = $0 })) {
                BlocklistSubscribeSheet(onSubscribed: { id in model.selectedBlocklistID = id })
            }
    }
}

private struct FirstRunOffers: ViewModifier {
    @Environment(AppModel.self) private var model

    private var canAsk: Bool { model.isLoaded && model.lastError == nil }
    private var asksAppleServices: Bool { canAsk && model.appleServicesOfferPending }
    private var asksTrackers: Bool {
        canAsk && !model.appleServicesOfferPending && model.trackerListOfferPending && model.settings.hasCompletedOnboarding
    }

    func body(content: Content) -> some View {
        content
            .alert(tr("Allow Apple services?"), isPresented: Binding(get: { asksAppleServices }, set: dismissAppleServices)) {
                Button(tr("Allow Apple Services"), action: model.acceptAppleServicesOffer)
                Button(tr("Don’t Allow"), role: .cancel, action: model.declineAppleServicesOffer)
            } message: {
                Text(tr("macOS connects in the background for iCloud, push notifications, time and software update. eNGF can allow Apple and iCloud domains for any app, and DNS lookups by macOS, with built-in rule groups that you can turn off in Rules. Other servers still follow your mode."))
            }
            .alert(tr("Block known trackers?"), isPresented: Binding(get: { asksTrackers }, set: dismissTrackers)) {
                Button(tr("Block Trackers"), action: model.acceptTrackerListOffer)
                Button(tr("Not Now"), role: .cancel, action: model.declineTrackerListOffer)
            } message: {
                Text(tr("eNGF includes a list of known analytics, advertising and crash reporting servers. Turning it on blocks them for every app. Sign-in, update, payment and AI services are never on it. You can turn it off in Blocklists or Settings, and allow single servers as exceptions."))
            }
    }

    private func dismissAppleServices(_ shown: Bool) {
        if !shown, model.appleServicesOfferPending { model.declineAppleServicesOffer() }
    }

    private func dismissTrackers(_ shown: Bool) {
        if !shown, model.trackerListOfferPending { model.declineTrackerListOffer() }
    }
}

#Preview("Root") {
    RootView()
        .environment(AppModel.preview)
        .frame(width: 1280, height: 800)
}
