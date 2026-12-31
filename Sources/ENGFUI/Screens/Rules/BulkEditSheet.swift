import SwiftUI
import ENGFCore

struct BulkEditRequest: Identifiable {
    let id = UUID()
    let ids: [UUID]
}

struct BulkEditSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let ids: [UUID]
    @State private var change = RuleBulkChange()

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section(tr("\(ids.count) Rules")) {
                    Picker(tr("Action"), selection: $change.action) {
                        Text(tr("Unchanged")).tag(RuleAction?.none)
                        ForEach([RuleAction.allow, .deny, .ask]) { Text($0.title).tag(RuleAction?.some($0)) }
                    }
                    onOff(tr("Enabled"), $change.isEnabled)
                    onOff(tr("Priority rule"), $change.isPriority).disabled(model.isTopToBottom)
                    Picker(tr("Group"), selection: $change.groupID) {
                        Text(tr("Unchanged")).tag(UUID?.none)
                        ForEach(model.groups) { Text($0.title).tag(UUID?.some($0.id)) }
                    }
                    onOff(tr("Include helpers"), $change.coversHelpers)
                    Picker(tr("VPN"), selection: $change.vpn) {
                        Text(tr("Unchanged")).tag(VPNPolicy??.none)
                        Text(tr("Not required")).tag(VPNPolicy??.some(nil))
                        Text(tr("Only through VPN")).tag(VPNPolicy??.some(.required))
                        Text(tr("Allowed without VPN")).tag(VPNPolicy??.some(.exempt))
                    }
                    Toggle(tr("Match any version"), isOn: $change.anyVersion)
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Save")) { save() }.keyboardShortcut(.defaultAction).disabled(change == RuleBulkChange())
            }
            .padding(Theme.Spacing.m)
        }
        .sheetFrame(width: Theme.Sheet.compact)
    }

    private func onOff(_ title: String, _ value: Binding<Bool?>) -> some View {
        Picker(title, selection: value) {
            Text(tr("Unchanged")).tag(Bool?.none)
            Text(tr("On")).tag(Bool?.some(true))
            Text(tr("Off")).tag(Bool?.some(false))
        }
    }

    private func save() {
        guard let problems = model.apply(change, to: ids) else { return }
        dismiss()
        if !problems.isEmpty {
            let reasons = Set(problems).sorted().joined(separator: "\n")
            model.fail(tr("Not every change fit"), tr("\(problems.count) of \(ids.count) rules kept part of what they had.") + "\n" + reasons)
        }
    }
}
