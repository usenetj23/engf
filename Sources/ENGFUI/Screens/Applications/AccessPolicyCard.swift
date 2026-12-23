import SwiftUI
import ENGFCore

struct AccessPolicyCard: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity

    var body: some View {
        if let set = model.policySet(for: app) {
            SectionCard("Internet Access Policy", symbol: "doc.text.fill") {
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
            if let developer = policy.developerName { KeyValueRow("Developer", developer) }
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
                    Text("Essential").font(.caption.weight(.semibold)).foregroundStyle(Theme.attention)
                        .help("The developer says the application depends on this connection")
                }
                if let action = model.policyVerdict(for: app, entry: entry) {
                    Group {
                        if action == .ask { Text("Asks").font(.caption).foregroundStyle(.secondary) } else { RuleBadge(action: action, showsLabel: true) }
                    }
                    .help("What your rules do with this connection now")
                }
            }
            Text(details(entry)).font(.caption).foregroundStyle(.secondary)
            Text(entry.purpose).font(.callout).fixedSize(horizontal: false, vertical: true).textSelection(.enabled)
            if let cost = entry.denyConsequences {
                Text("If denied: \(cost)").font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, Theme.Spacing.xs)
    }

    private func details(_ entry: InternetAccessPolicy.Connection) -> String {
        let ports = entry.ports.isEmpty ? "any port"
            : "port " + entry.ports.map { $0.lowerBound == $0.upperBound ? "\($0.lowerBound)" : "\($0.lowerBound) to \($0.upperBound)" }.joined(separator: ", ")
        return [entry.isIncoming ? "Incoming" : "Outgoing", entry.transport?.title ?? "Any protocol", ports].joined(separator: ", ")
    }
}
