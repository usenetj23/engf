import SwiftUI
import ENGFCore

struct ContainAgentSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let agent: AppRef
    let known: KnownAgent

    @State private var observed: [ObservedDomain] = []
    @State private var kept: Set<String> = []
    @State private var localNetwork = false
    @State private var hasRead = false

    private var providerDomains: [String] { known.providerDomains }
    private var plan: AgentContainment.Plan {
        model.containmentPlan(agent: agent, providerDomains: providerDomains, domains: kept.sorted(), localNetwork: localNetwork)
    }

    var body: some View {
        let plan = plan
        VStack(spacing: 0) {
            Form {
                Section("Program") {
                    LabeledContent(known.name) {
                        Text(agent.path ?? agent.bundleID ?? "").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                    }
                }
                Section("Seen in the last 7 days") {
                    if hasRead && observed.isEmpty { Text("Nothing recorded for this agent.").foregroundStyle(.secondary) }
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
                }
                Section {
                    Toggle("Local network", isOn: $localNetwork)
                        .help("Also allow connections to devices on the local network. Connections to this Mac itself are always allowed.")
                }
                Section("Rules that will be made") {
                    ForEach(plan.sentences, id: \.self) { Text($0) }
                    ForEach(plan.keptBlocked, id: \.self) { Text("\($0) stays blocked by your existing rules.").foregroundStyle(.secondary) }
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Contain") {
                    if model.containAgent(agent, providerDomains: providerDomains, domains: kept.sorted(), localNetwork: localNetwork) != nil { dismiss() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(model.isSettingsLocked)
                .help(model.isSettingsLocked ? "Settings are locked. Unlock them in Settings first." : "Make the rule group. Turn it off in Rules to lift it.")
            }
            .padding(Theme.Spacing.m)
        }
        .frame(minWidth: 560, minHeight: 520)
        .navigationTitle("Contain \(known.name)")
        .task {
            let found = await model.observedDomains(of: [agent], days: 7)
            observed = found.filter { item in !providerDomains.contains { DomainName.matches(host: item.domain, domain: $0) } }
            hasRead = true
        }
    }

    private func binding(_ domain: String) -> Binding<Bool> {
        Binding(get: { kept.contains(domain) }, set: { if $0 { kept.insert(domain) } else { kept.remove(domain) } })
    }
}
