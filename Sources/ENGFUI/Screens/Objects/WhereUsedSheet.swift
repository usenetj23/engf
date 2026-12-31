import SwiftUI
import ENGFCore

struct WhereUsedSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let title: String
    let target: ReferenceTarget

    var body: some View {
        let found = model.references(to: target)
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text(tr("Where Used: \(title)")).font(.title3.weight(.semibold))
            if found.isEmpty {
                ContentUnavailableView(tr("Not used by any rule"), systemImage: "link.badge.plus")
            } else {
                List(found) { reference in
                    HStack {
                        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                            Text(reference.holderName).lineLimit(2)
                            Text(shown(reference.detail)).font(.caption).foregroundStyle(.secondary)
                        }
                        Spacer(minLength: Theme.Spacing.s)
                        if let id = reference.ruleID {
                            Button {
                                dismiss()
                                model.showInRules(id)
                            } label: { Image(systemName: "arrow.right.circle") }
                                .buttonStyle(.borderless)
                                .accessibilityLabel(tr("Show rule in Rules"))
                                .help(tr("Show this rule in Rules"))
                        }
                    }
                }
            }
            HStack { Spacer(); Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction) }
        }
        .padding()
        .listSheetFrame(width: Theme.Sheet.compact, idealHeight: 360)
    }
}

struct WhereUsedItem: Identifiable {
    let title: String
    let target: ReferenceTarget
    var id: ReferenceTarget { target }
}
