import SwiftUI
import ENGFCore

struct AgentProfileSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    let template: ProfileTemplate
    @State private var name: String
    @State private var agents: [AppRef] = []
    @State private var services: Set<String>
    @State private var installed: [AppCandidate] = []

    init(template: ProfileTemplate = .aiAgent) {
        self.template = template
        _name = State(initialValue: template.title)
        _services = State(initialValue: template.defaultServices)
    }
    @State private var extraHosts = ""
    @State private var days = 7
    @State private var observed: [ObservedDomain] = []
    @State private var keptDomains: Set<String> = []
    @State private var hasRead = false
    @State private var activateNow = false

    private var extraList: [String] {
        extraHosts.split(whereSeparator: { $0 == "," || $0 == " " || $0.isNewline }).map(String.init)
    }
    private var servers: [ServerMatcher] {
        AgentProfile.servers(services: AgentServiceCatalog.all.filter { services.contains($0.id) },
                             extraHosts: extraList, domains: keptDomains.sorted())
    }

    var body: some View {
        VStack(spacing: 0) {
            Form {
                Section(tr("Profile")) {
                    TextField(tr("Name"), text: $name)
                        .help(tr("The name of the profile that is created"))
                }
                Section(tr("Programs")) {
                    ForEach(agents, id: \.self) { agent in
                        HStack {
                            Text(agent.name)
                            Text(agent.path ?? agent.bundleID ?? "").foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                            Spacer()
                            Button(tr("Remove"), systemImage: "minus.circle") { agents.removeAll { $0 == agent } }
                                .labelStyle(.iconOnly).buttonStyle(.borderless)
                                .help(tr("Take this program off the list"))
                        }
                    }
                    Menu(tr("Add Program")) {
                        if !installed.isEmpty {
                            Section(tr("Package Managers on This Mac")) { ForEach(installed) { app in Button(app.path ?? app.name) { add(app) } } }
                        }
                        let running = AppCatalog.running()
                        ForEach(running) { app in Button(app.name) { add(app) } }
                        if !running.isEmpty { Divider() }
                        Button(tr("Choose File…")) { AppCatalog.chooseFile(add) }
                    }
                    .help(template == .aiAgent
                        ? tr("An application, or a command-line tool such as claude, codex or node. Programs they start are limited too.")
                        : tr("A package manager such as cargo or uv. npm, pnpm and yarn run as node, and pip as python3: choosing those limits everything they run."))
                }
                Section(tr("Services it may use")) {
                    ForEach(AgentServiceCatalog.all) { service in
                        Toggle(isOn: binding(for: service.id)) { Text(service.name) }
                            .help(service.hosts.joined(separator: ", "))
                    }
                    TextField(tr("Other servers"), text: $extraHosts)
                        .help(tr("Host names separated by commas, allowed exactly as written"))
                }
                Section(tr("Observe, then codify")) {
                    Stepper(tr("Last \(days) days of the Connection Log"), value: $days, in: 1...90)
                        .help(tr("How many days of the Connection Log on this Mac are read, from 1 to 90"))
                    Button(tr("Read the Log")) { Task { await read() } }
                        .disabled(agents.isEmpty)
                        .help(tr("Lists the domains the chosen programs reached; the ones you tick are allowed. Nothing leaves this Mac."))
                    if hasRead && observed.isEmpty {
                        Text(tr("Nothing recorded for these programs in this period.")).foregroundStyle(.secondary)
                    }
                    ForEach(observed) { item in
                        Toggle(isOn: observedBinding(item.domain)) {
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
                    Toggle(tr("Activate now"), isOn: $activateNow)
                        .help(tr("Switches to the new profile at once. Otherwise it applies when you switch to it."))
                }
            }
            .formStyle(.grouped)
            Divider()
            HStack {
                Spacer()
                Button(tr("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(tr("Create Profile")) { create() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(agents.isEmpty || name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .padding(Theme.Spacing.m)
        }
        .frame(minWidth: 560, minHeight: 560)
        .navigationTitle(tr("New \(template.title) Profile"))
        .task { if template == .packageManagers { installed = await Self.installedPackageManagers() } }
    }

    private func binding(for id: String) -> Binding<Bool> {
        Binding(get: { services.contains(id) }, set: { if $0 { services.insert(id) } else { services.remove(id) } })
    }

    private func observedBinding(_ domain: String) -> Binding<Bool> {
        Binding(get: { keptDomains.contains(domain) }, set: { if $0 { keptDomains.insert(domain) } else { keptDomains.remove(domain) } })
    }

    private func add(_ app: AppCandidate) {
        var resolved = app
        if let path = app.path { resolved.path = URL(fileURLWithPath: path).resolvingSymlinksInPath().path }
        var ref = resolved.ref()
        if ref.identifyBy == .path, let path = ref.path { ref.pinnedHash = AppIdentityResolver.codeHash(executablePath: path) }
        if !agents.contains(ref) { agents.append(ref) }
    }

    private func read() async {
        observed = await model.observedDomains(of: agents, days: days)
        hasRead = true
        keptDomains.formIntersection(observed.map(\.domain))
    }

    private func create() {
        if model.createAgentProfile(name: name, agents: agents, servers: servers, activate: activateNow, template: template) != nil { dismiss() }
    }

    @concurrent private static func installedPackageManagers() async -> [AppCandidate] {
        let home = FileManager.default.homeDirectoryForCurrentUser.path
        var seen = Set<String>()
        let hood = ProfileTemplate.hoodExecutable(home: home).flatMap { AppCatalog.candidate(forFileAt: URL(fileURLWithPath: $0)) }
        return (hood.map { [$0] } ?? []) + ProfileTemplate.packageManagerFolders(home: home).flatMap { folder in
            ProfileTemplate.packageManagerNames.compactMap { name -> AppCandidate? in
                let link = URL(fileURLWithPath: "\(folder)/\(name)")
                guard FileManager.default.isExecutableFile(atPath: link.path) else { return nil }
                let path = link.resolvingSymlinksInPath().path
                guard seen.insert(path).inserted else { return nil }
                return AppCatalog.candidate(forFileAt: URL(fileURLWithPath: path))
            }
        }
    }
}
