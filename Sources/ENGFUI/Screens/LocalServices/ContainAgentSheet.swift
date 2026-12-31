import SwiftUI
import ENGFCore

struct ContainAgentSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let agent: AppRef
    let known: KnownAgent?

    @State private var observed: [ObservedDomain] = []
    @State private var kept: Set<String> = []
    @State private var localNetwork = false
    @State private var hasRead = false
    @State private var addresses = 0
    @State private var isCut = false

    private var providerDomains: [String] { known?.providerDomains ?? [] }
    private var name: String { known?.name ?? agent.name }
    private var plan: AgentContainment.Plan {
        model.containmentPlan(agent: agent, providerDomains: providerDomains, domains: kept.sorted(), localNetwork: localNetwork)
    }

    var body: some View {
        let plan = plan
        VStack(spacing: 0) {
            Form {
                Section(tr("Program")) {
                    LabeledContent(name) {
                        Text(agent.path ?? agent.bundleID ?? "").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                }
                Section(tr("Seen in the last 7 days")) {
                    if hasRead && observed.isEmpty { Text(tr("Nothing recorded for this program.")).foregroundStyle(.secondary) }
                    ForEach(observed) { item in
                        Toggle(isOn: binding(item.domain)) {
                            HStack {
                                Text(item.domain)
                                Spacer()
                                Text("\(item.connections)").foregroundStyle(.secondary).monospacedDigit()
                            }
                        }
                        .help(item.hosts.sorted().joined(separator: ", "))
                    }
                    if addresses > 0 {
                        LabeledContent(tr("Servers known only by address, will be blocked")) { Text("\(addresses)").foregroundStyle(Theme.attention) }
                    }
                    if isCut { Text(tr("The log is longer than eNGF read, so servers may be missing.")).foregroundStyle(Theme.attention) }
                }
                Section {
                    Toggle(tr("Local network"), isOn: $localNetwork)
                        .help(tr("Also allow connections to devices on the local network. Connections to this Mac itself are always allowed."))
                }
                Section(tr("Rules that will be made")) {
                    ForEach(plan.sentences, id: \.self) { Text($0) }
                    ForEach(plan.keptBlocked, id: \.self) { Text(tr("\($0) stays blocked by your existing rules.")).foregroundStyle(.secondary) }
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Contain")) {
                    if model.containAgent(agent, providerDomains: providerDomains, domains: kept.sorted(), localNetwork: localNetwork) != nil { dismiss() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.isSettingsLocked || !hasRead)
                .help(model.isSettingsLocked ? tr("Settings are locked. Unlock them in Settings first.") : tr("Make the rule group. Turn it off in Rules to lift it."))
            }
            .padding(Theme.Spacing.m)
        }
        .frame(minWidth: 560, minHeight: 520)
        .navigationTitle(tr("Contain \(name)"))
        .task {
            let seen = await model.observedServers(of: [agent], days: 7)
            guard !Task.isCancelled else { return }
            (addresses, isCut) = (seen.addresses, seen.isCut)
            let found = seen.domains
            observed = found.filter { item in !providerDomains.contains { DomainName.matches(host: item.domain, domain: $0) } }
            if known == nil { kept = Set(observed.filter(\.wasAllowed).map(\.domain)) }
            hasRead = true
        }
    }

    private func binding(_ domain: String) -> Binding<Bool> {
        Binding(get: { kept.contains(domain) }, set: { if $0 { kept.insert(domain) } else { kept.remove(domain) } })
    }
}
