import SwiftUI
import ENGFCore

struct MonitorConditionSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var condition: MonitorCondition

    init(condition: MonitorCondition) { _condition = State(initialValue: condition) }

    private var isNew: Bool { !model.monitorFilter.conditions.contains { $0.id == condition.id } }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(isNew ? tr("New Filter") : tr("Change Filter")).font(.headline)
            Form {
                Picker(tr("Field"), selection: $condition.field) {
                    ForEach(MonitorCondition.Field.allCases) { Text($0.title).tag($0) }
                }
                Picker(tr("Filter"), selection: $condition.op) {
                    ForEach(condition.field.operators) { Text($0.title).tag($0) }
                }
                LabeledContent(tr("Value")) {
                    HStack {
                        TextField(tr("Value"), text: $condition.text, prompt: Text(condition.field.example)).labelsHidden()
                            .onSubmit(apply)
                        choices
                    }
                }
            }
            .formStyle(.grouped)
            HStack {
                Spacer()
                Button(tr("Close"), role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Apply"), action: apply).keyboardShortcut(.defaultAction).disabled(condition.isEmpty)
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: Theme.Sheet.medium)
        .onChange(of: condition.field) { _, field in
            if !field.operators.contains(condition.op) { condition.op = .equals }
            condition.text = ""
        }
    }

    private var choices: some View {
        let list = model.monitorChoices(for: condition.field)
        return Menu(tr("Choose")) {
            ForEach(list, id: \.value) { item in
                Toggle(item.title, isOn: Binding(
                    get: { condition.values.contains { $0.caseInsensitiveCompare(item.value) == .orderedSame } },
                    set: { on in
                        var values = condition.values.filter { $0.caseInsensitiveCompare(item.value) != .orderedSame }
                        if on { values.append(item.value) }
                        condition.text = values.joined(separator: ", ")
                    }))
            }
        }
        .fixedSize()
        .disabled(list.isEmpty)
    }

    private func apply() {
        guard !condition.isEmpty else { return }
        model.saveMonitorCondition(condition)
        dismiss()
    }
}
