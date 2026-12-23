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
                Section("\(ids.count) Rules") {
                    Picker("Action", selection: $change.action) {
                        Text("Unchanged").tag(RuleAction?.none)
                        ForEach([RuleAction.allow, .deny, .ask]) { Text($0.title).tag(RuleAction?.some($0)) }
                    }
                    onOff("Enabled", $change.isEnabled)
                    onOff("Priority rule", $change.isPriority).disabled(model.isTopToBottom)
                    Picker("Group", selection: $change.groupID) {
                        Text("Unchanged").tag(UUID?.none)
                        ForEach(model.groups) { Text($0.name).tag(UUID?.some($0.id)) }
                    }
                    onOff("Include helpers", $change.coversHelpers)
                    Picker("VPN", selection: $change.vpn) {
                        Text("Unchanged").tag(VPNPolicy??.none)
                        Text("Not required").tag(VPNPolicy??.some(nil))
                        Text("Only through VPN").tag(VPNPolicy??.some(.required))
                        Text("Allowed without VPN").tag(VPNPolicy??.some(.exempt))
                    }
                    Toggle("Match any version", isOn: $change.anyVersion)
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save") { save() }.keyboardShortcut(.defaultAction).disabled(change == RuleBulkChange())
            }
            .padding(Theme.Spacing.m)
        }
        .sheetFrame(width: Theme.Sheet.compact)
    }

    private func onOff(_ title: String, _ value: Binding<Bool?>) -> some View {
        Picker(title, selection: value) {
            Text("Unchanged").tag(Bool?.none)
            Text("On").tag(Bool?.some(true))
            Text("Off").tag(Bool?.some(false))
        }
    }

    private func save() {
        guard let problems = model.apply(change, to: ids) else { return }
        dismiss()
        if !problems.isEmpty {
            let reasons = Set(problems).sorted().joined(separator: "\n")
            model.fail("Not every change fit", "\(problems.count) of \(ids.count) rules kept part of what they had.\n\(reasons)")
        }
    }
}
