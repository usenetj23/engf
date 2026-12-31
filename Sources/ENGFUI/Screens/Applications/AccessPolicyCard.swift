import SwiftUI
import ENGFCore

struct AccessPolicyCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        if let set = model.policySet(for: app) {
            SectionCard(tr("Internet Access Policy"), symbol: "doc.text.fill") {
                VStack(alignment: .leading, spacing: Theme.Spacing.m) {
                    if let policy = set.app { policyView(policy) }
                    ForEach(set.components, id: \.relativePath) { component in
                        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                            Text(component.name).font(.callout.weight(.semibold))
                            policyView(component.policy)
                        }
                    }
                }
            }
        }
    }

    private func policyView(_ policy: InternetAccessPolicy) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            if let developer = policy.developerName { KeyValueRow(tr("Developer"), developer) }
            Text(policy.applicationDescription).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            ForEach(Array(policy.connections.enumerated()), id: \.offset) { _, entry in entryView(entry) }
        }
    }

    private func entryView(_ entry: InternetAccessPolicy.Connection) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.xs) {
                Text(entry.hosts.joined(separator: ", ")).font(.egMonoSmall).lineLimit(2).truncationMode(.middle).textSelection(.enabled)
                Spacer(minLength: 0)
                if entry.relevance == .essential {
                    Text(tr("Essential")).font(.caption.weight(.semibold)).foregroundStyle(Theme.attention)
                        .help(tr("The developer says the application depends on this connection"))
                }
                if let action = model.policyVerdict(for: app, entry: entry) {
                    Group {
                        if action == .ask { Text(tr("Asks")).font(.caption).foregroundStyle(.secondary) } else { RuleBadge(action: action, showsLabel: true) }
                    }
                    .help(tr("What your rules do with this connection now"))
                }
            }
            Text(details(entry)).font(.caption).foregroundStyle(.secondary)
            Text(entry.purpose).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            if let cost = entry.denyConsequences {
                Text(tr("If denied: \(cost)")).font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    private func details(_ entry: InternetAccessPolicy.Connection) -> String {
        let ports = entry.ports.isEmpty ? tr("any port") : tr("port \(entry.ports.map(Self.portText).joined(separator: ", "))")
        return [entry.isIncoming ? tr("Incoming") : tr("Outgoing"), entry.transport?.title ?? tr("Any protocol"), ports].joined(separator: ", ")
    }

    private static func portText(_ range: ClosedRange<UInt16>) -> String {
        range.lowerBound == range.upperBound ? String(range.lowerBound) : tr("\(String(range.lowerBound)) to \(String(range.upperBound))")
    }
}
