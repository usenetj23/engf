import SwiftUI
import ENGFCore

struct AlertSameAppList: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let isResolving: Bool
    let onAnswer: (PendingAlert, RuleAction) -> Void
    @State private var isShowingList = false

    private static let rowHeight: CGFloat = 34
    private static let listPadding: CGFloat = 24
    private static let maxListHeight: CGFloat = 300

    var body: some View {
        let siblings = model.pendingAlerts.filter { $0.app.id == alert.app.id }
        if siblings.count > 1 {
            Button("\(siblings.count) servers waiting for \(alert.app.name)", systemImage: "list.bullet") { isShowingList.toggle() }
                .buttonStyle(.link)
                .popover(isPresented: $isShowingList, arrowEdge: .bottom) { list(of: siblings) }
        }
    }

    private func list(of siblings: [PendingAlert]) -> some View {
        ScrollView {
            VStack(spacing: Theme.Spacing.s) {
                ForEach(siblings) { sibling in row(for: sibling) }
            }
            .padding(Theme.Spacing.m)
        }
        .frame(width: 420, height: Swift.min(CGFloat(siblings.count) * Self.rowHeight + Self.listPadding, Self.maxListHeight))
    }

    private func row(for sibling: PendingAlert) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Text("\(sibling.endpoint.serverTitle), port \(String(sibling.endpoint.servicePort(sibling.direction)))")
                .lineLimit(1)
                .truncationMode(.middle)
                .help(sibling.detailLine)
            Spacer(minLength: 12)
            Button("Deny") { onAnswer(sibling, .deny) }
            Button("Allow") { onAnswer(sibling, .allow) }
        }
        .disabled(isResolving)
    }
}

struct AlertChangedProgramNote: View {
    @Environment(AppModel.self) private var model
    let alert: PendingAlert
    let isResolving: Bool

    var body: some View {
        if !model.changedProgramRules(for: alert.app).isEmpty {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.s) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.attention)
                    .accessibilityHidden(true)
                Text("This program changed since your rule for it was made. Allow trusts the new version.")
                    .font(.callout)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Button("Deny This Program", action: denyProgram)
                    .disabled(isResolving)
                    .help("Deny every connection of this program until you delete the rule")
            }
            .padding(.horizontal, Theme.Spacing.m)
            .padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.inset, style: .continuous))
        }
    }

    private func denyProgram() {
        guard model.inputGuard.allowsAction else { return }
        Task { await model.denyChangedProgram(alert) }
    }
}
