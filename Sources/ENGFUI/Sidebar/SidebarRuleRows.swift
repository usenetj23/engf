import SwiftUI
import ENGFCore

struct SidebarSubRow: View {
    let title: String
    let symbol: String
    let count: Int
    let indent: CGFloat

    var body: some View {
        Label {
            HStack {
                Text(title).lineLimit(1)
                Spacer(minLength: 4)
                SidebarCount(count)
            }
        } icon: {
            Image(systemName: symbol)
        }
        .padding(.leading, indent)
    }
}

struct SidebarSmartRow: View {
    @Environment(AppModel.self) private var model
    let list: RuleSmartList
    let indent: CGFloat

    var body: some View {
        Label {
            HStack {
                Text(list.title)
                Spacer()
                if list == .unapproved { unapprovedBadge }
            }
        } icon: {
            Image(systemName: list.symbolName).foregroundStyle(list.tint)
        }
        .help(list.help)
        .padding(.leading, indent)
        .tag(SidebarSelection.smart(list))
    }

    @ViewBuilder
    private var unapprovedBadge: some View {
        let count = model.rules.filter(\.isUnapproved).count
        if count > 0 {
            Text("\(count)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.white)
                .padding(.horizontal, 5)
                .padding(.vertical, 1)
                .background(Theme.accent, in: Capsule())
                .accessibilityLabel("\(count) unapproved rules")
        }
    }
}

struct SidebarRuleGroupRow: View {
    @Environment(AppModel.self) private var model
    let group: RuleGroup
    let indent: CGFloat
    @Binding var dropTarget: UUID?
    let rename: () -> Void
    let delete: () -> Void

    var body: some View {
        Label {
            HStack(spacing: Theme.Spacing.s) {
                Text(group.name).lineLimit(1)
                Spacer(minLength: 4)
                SidebarCount(model.rules.filter { $0.groupID == group.id }.count)
                Toggle("Group enabled",
                       isOn: Binding(get: { group.isEnabled }, set: { model.setGroupEnabled(group.id, $0) }))
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                    .labelsHidden()
                    .help(group.isEnabled ? "Turn this group off" : "Turn this group on")
            }
        } icon: {
            RoundedRectangle(cornerRadius: 3, style: .continuous)
                .fill(Theme.color(for: group.color))
                .frame(width: 9, height: 9)
                .accessibilityHidden(true)
        }
        .padding(.leading, indent)
        .opacity(group.isEnabled ? 1.0 : 0.55)
        .padding(.vertical, 1)
        .sidebarDrop(group.id, target: $dropTarget) { payloads in moveRules(RuleDrag.ids(from: payloads)) }
        .draggable(RuleDrag.payload(group.id))
        .contextMenu { menu }
        .accessibilityElement(children: .contain)
    }

    @ViewBuilder
    private var menu: some View {
        Button("Rename…", systemImage: "pencil", action: rename)
        if !model.ruleSeparators.isEmpty {
            let holder = model.ruleSeparators.first { $0.heldGroups.contains(group.id) }?.id
            Menu("Move to Separator", systemImage: "rectangle.split.1x2") {
                ForEach(model.ruleSeparators.filter { $0.automatic == nil }) { separator in
                    Button(separator.name) { model.assignGroups([group.id], toSeparator: separator.id) }
                        .disabled(holder == separator.id)
                }
                Divider()
                Button("No Separator") { model.assignGroups([group.id], toSeparator: nil) }.disabled(holder == nil)
            }
        }
        RuleGroupColorMenu(group: group)
        if model.isTopToBottom {
            Toggle("Keep at Bottom", systemImage: "arrow.down.to.line", isOn: Binding(get: { group.keepsAtBottom == true }, set: { keep in
                var changed = group
                changed.keepsAtBottom = keep ? true : nil
                model.updateGroup(changed)
            }))
        }
        Toggle("Only on This Mac", systemImage: "desktopcomputer", isOn: Binding(get: { group.machineID != nil }, set: { only in
            var changed = group
            changed.machineID = only ? model.settings.ruleSyncID : nil
            model.updateGroup(changed)
        }))
        Button(group.isEnabled ? "Turn Off" : "Turn On", systemImage: "power") {
            model.setGroupEnabled(group.id, !group.isEnabled)
        }
        Divider()
        Button("Delete Group…", systemImage: "trash", role: .destructive, action: delete)
    }

    private func moveRules(_ ids: [UUID]) -> Bool {
        if ids.isEmpty { return false }
        ids.forEach { model.moveRule($0, toGroup: group.id) }
        return true
    }
}
