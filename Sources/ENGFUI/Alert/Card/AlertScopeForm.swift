import SwiftUI
import ENGFCore

struct AlertScopeForm: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    @Binding var draft: AlertAnswerDraft
    let servers: [AlertOption<AlertDecision.ServerScope>]
    let durations: [AlertOption<AlertDecision.Remember>]
    let responsible: AppIdentity?
    let summary: String
    var editingNotes: FocusState<Bool>.Binding

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.panel) {
            AlertChoicePicker(title: tr("Server"), options: servers, selection: $draft.serverScope, style: .menu)
                .help(serverHelp)
            HStack(alignment: .top, spacing: Theme.Spacing.m) {
                AlertChoicePicker(title: tr("Port"), options: AlertChoices.portOptions(for: alert), selection: $draft.portScope,
                                  style: .segmented)
                AlertChoicePicker(title: tr("Remember"), options: durations, selection: $draft.remember, style: .menu)
                    .help(tr("Option Command Up or Down"))
            }
            limits
            TextField(tr("Notes"), text: $draft.notes)
                .textFieldStyle(.roundedBorder)
                .focused(editingNotes)
            Divider()
            Text(summary)
                .font(.callout)
                .foregroundStyle(.secondary)
                .lineLimit(2, reservesSpace: true)
                .truncationMode(.middle)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .alertCard()
    }

    private var serverHelp: String {
        let label = servers.first { $0.value == draft.serverScope }?.label ?? ""
        return tr("\(label) (Option Command Left or Right)")
    }

    @ViewBuilder private var limits: some View {
        if let script = alert.app.script {
            Toggle(tr("Only when running \(script.name)"), isOn: $draft.limitToScript).help(script.path)
        }
        if let responsible {
            Toggle(tr("Only when started by \(responsible.name)"), isOn: $draft.limitToStarter)
        }
        if model.profiles.count > 1, let profile = model.activeProfile {
            Toggle(tr("Only in the \(profile.title) profile"), isOn: $draft.limitToProfile)
        }
    }
}

struct AlertChoicePicker<Value: Hashable, Style: PickerStyle>: View {
    let title: String
    let options: [AlertOption<Value>]
    @Binding var selection: Value
    let style: Style

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.row) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Picker(title, selection: $selection) {
                ForEach(options, id: \.value) { Text($0.label).tag($0.value) }
            }
            .pickerStyle(style)
            .labelsHidden()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct AlertChoiceKeys: View {
    @Binding var draft: AlertAnswerDraft
    let servers: [AlertDecision.ServerScope]
    let durations: [AlertDecision.Remember]

    var body: some View {
        ZStack {
            key(tr("Longer"), .downArrow) { draft.remember = AlertChoices.neighbour(of: draft.remember, in: durations, offset: 1) }
            key(tr("Shorter"), .upArrow) { draft.remember = AlertChoices.neighbour(of: draft.remember, in: durations, offset: -1) }
            key(tr("Wider server"), .rightArrow) { draft.serverScope = AlertChoices.neighbour(of: draft.serverScope, in: servers, offset: 1) }
            key(tr("Narrower server"), .leftArrow) { draft.serverScope = AlertChoices.neighbour(of: draft.serverScope, in: servers, offset: -1) }
            key(tr("Port"), "p") { draft.portScope = draft.portScope == .any ? .one : .any }
        }
        .opacity(0)
        .accessibilityHidden(true)
    }

    private func key(_ title: String, _ key: KeyEquivalent, perform: @escaping () -> Void) -> some View {
        Button(title, action: perform).keyboardShortcut(key, modifiers: [.command, .option])
    }
}
