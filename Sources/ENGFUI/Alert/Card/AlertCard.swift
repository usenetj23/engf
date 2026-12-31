import SwiftUI
import ENGFCore

struct AlertCard: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let titlebar: AlertTitlebar
    let hostGroups: [HostGroup]
    @State private var showsInsight: Bool
    @State private var draft: AlertAnswerDraft
    @State private var footer = AlertFooterState()
    @State private var isResolving = false
    @State private var keysArmed = false
    @State private var responsible: AppIdentity?
    @State private var listensToKeyboard = false
    @State private var packageNote: String?
    @State private var flawNote: String?
    @FocusState private var editingNotes: Bool

    static let keyArmingDelay = Duration.milliseconds(700)

    init(alert: PendingAlert, titlebar: AlertTitlebar, settings: AppSettings, hostGroups: [HostGroup], showsInsight: Bool) {
        self.alert = alert
        self.titlebar = titlebar
        self.hostGroups = hostGroups
        let scopes = AlertChoices.serverScopes(for: alert, hostGroups: hostGroups)
        _draft = State(initialValue: AlertAnswerDraft(
            serverScope: AlertChoices.initialServerScope(for: alert, among: scopes, preferred: settings.defaultAlertScope),
            remember: AlertChoices.initialRemember(for: alert, preferred: settings.defaultAlertRemember)))
        _showsInsight = State(initialValue: showsInsight)
    }

    private var isSuggestion: Bool { model.isSuggestion(alert) }

    var body: some View {
        VStack(alignment: .leading, spacing: AlertCardMetrics.sectionGap) {
            AlertHeader(alert: alert, titlebar: titlebar, isResolving: isResolving) { footer.confirmingAll = $0 }
            HStack(alignment: .top, spacing: AlertCardMetrics.columnGap) {
                decisionColumn.frame(width: ConnectionAlertView.decisionWidth)
                if showsInsight {
                    Color.clear
                        .frame(width: ConnectionAlertView.insightWidth)
                        .overlay(alignment: .top) { AlertInsightView(alert: alert) }
                }
            }
            Divider()
            footerView
                .drawnAsActive()
        }
        .padding([.horizontal, .bottom], AlertCardMetrics.margin)
        .frame(width: showsInsight ? ConnectionAlertView.cardWidth : ConnectionAlertView.compactWidth)
        .accessibilityElement(children: .contain)
        .accessibilityLabel(tr("New connection alert"))
        .background {
            AlertChoiceKeys(draft: $draft, servers: serverOptions.map(\.value), durations: rememberOptions.map(\.value))
        }
        .onAppear { if isSuggestion, draft.remember == .once { draft.remember = .forever } }
        .task { await model.prepareAlertInsight(for: alert) }
        .task { await model.checkLoadedLibraries(for: alert) }
        .task { await model.checkAccessPolicy(for: alert) }
        .task { responsible = await Self.responsibleApplication(of: alert) }
        .task {
            let flaws = await model.knownFlaws(of: alert.app)
            flawNote = flaws?.isWarning == true ? flaws?.note : nil
        }
        .task { packageNote = await AlertPackageNote.text(for: alert, in: model) }
        .task { listensToKeyboard = await Self.listensToKeyboard(alert) }
        .task {
            try? await Task.sleep(for: Self.keyArmingDelay)
            keysArmed = true
        }
    }

    private var serverOptions: [AlertOption<AlertDecision.ServerScope>] {
        AlertChoices.serverOptions(for: alert, hostGroups: hostGroups)
    }

    private var rememberOptions: [AlertOption<AlertDecision.Remember>] {
        AlertChoices.rememberOptions(isSuggestion: isSuggestion)
    }

    private var decisionColumn: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            AlertRoute(alert: alert, appName: AlertChoices.applicationTitle(of: alert, responsible: responsible),
                       onQuit: { footer.confirmingQuit = $0 },
                       onDenyAndQuit: model.canDenyAndQuit(alert) ? { footer.confirmingDenyAndQuit = true } : nil)
            AlertSameAppList(alert: alert, isResolving: isResolving) { other, action in
                let chosen = draft.decision(action, forOther: other)
                perform { await model.resolveAlert(other, decision: chosen) }
            }
            AlertChangedProgramNote(alert: alert, isResolving: isResolving)
            if let software = MonitoringSoftware(alert.app) { AlertPackageNote(text: software.summary, symbol: "building.2") }
            if let packageNote { AlertPackageNote(text: packageNote) }
            if let flawNote { AlertPackageNote(text: flawNote, symbol: "ladybug") }
            AlertPolicyNote(note: model.policyNote(for: alert))
            AlertWarnings(warnings: ProgramWarning.of(alert.app, host: alert.endpoint.host) + (model.loadedLibraryWarning(for: alert).map { [$0] } ?? [])
                          + model.systemWarnings(for: alert) + (listensToKeyboard ? [.listensToKeyboard] : []))
            AlertFacts(alert: alert, parent: responsible)
            if !showsInsight { AlertSuggestionCard(alert: alert) }
            AlertScopeForm(alert: alert, draft: $draft, servers: serverOptions, durations: rememberOptions,
                           responsible: responsible, summary: currentDecision.summary(for: alert), editingNotes: $editingNotes)
        }
    }

    private var currentDecision: AlertDecision { draft.decision(.allow, for: alert, starter: responsible) }

    @ViewBuilder private var footerView: some View {
        switch footer.mode(pid: alert.pid) {
        case .answer:
            AlertAnswerBar(alert: alert, keysActive: keysArmed && !editingNotes, commandKeyActive: keysArmed,
                           onMoreOptions: { model.presentNewRuleEditor(for: alert, decision: currentDecision) },
                           scope: draft.serverScope, onSimilar: allowSimilar, onAnswer: answer)
                .disabled(isResolving)
        case .confirmAll(let action):
            AlertConfirmAllBar(action: action, alerts: model.pendingAlerts, onCancel: { footer.confirmingAll = nil }) {
                let chosen = draft.decisionForAll(action)
                perform { await model.resolveAllAlerts(decision: chosen) }
            }
            .disabled(isResolving)
        case .confirmQuit(let force, let pid):
            AlertConfirmQuitBar(appName: alert.app.name, force: force, onCancel: { footer.confirmingQuit = nil }) {
                model.quitProgram(alert.app, pid: pid, force: force)
                footer.confirmingQuit = nil
            }
        case .confirmDenyAndQuit:
            AlertConfirmDenyAndQuitBar(appName: alert.app.name, onCancel: { footer.confirmingDenyAndQuit = false }) {
                let chosen = draft.decision(.deny, for: alert, starter: responsible)
                perform { await model.denyAndQuit(alert, decision: chosen) }
            }
            .disabled(isResolving)
        }
    }

    private func answer(_ action: RuleAction) {
        let chosen = draft.decision(action, for: alert, starter: responsible)
        perform { await model.resolveAlert(alert, decision: chosen) }
    }

    private func allowSimilar() {
        let chosen = draft.decision(.allow, for: alert, starter: responsible)
        perform { await model.allowSimilar(alert, basedOn: chosen) }
    }

    private func perform(_ work: @escaping () async -> Void) {
        guard !isResolving, model.inputGuard.allowsAction else { return }
        isResolving = true
        Task {
            await work()
            isResolving = false
        }
    }

    @concurrent private static func listensToKeyboard(_ alert: PendingAlert) async -> Bool {
        (!alert.app.isSealedSystemProgram || InterpreterScript.isInterpreter(alert.app.path))
            && KeyboardListeners.includes(pid: alert.pid, path: alert.app.path)
    }

    @concurrent private static func responsibleApplication(of alert: PendingAlert) async -> AppIdentity? {
        guard let pid = alert.pid,
              let owner = ResponsibleProcess.pid(for: pid),
              let path = AppIdentityResolver.executablePath(pid: owner) else { return nil }
        let identity = AppIdentityResolver().identity(executablePath: path)
        return identity.id == alert.app.id ? nil : identity
    }
}
