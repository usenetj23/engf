import SwiftUI
import AppKit
import ENGFCore

struct IntelligenceSettings: View {
    enum Part { case reputation, ai }

    var part: Part?

    @Environment(AppModel.self) private var model

    @State private var keyDraft = ""
    @State private var shownKeySections: Set<KeyService> = []

    enum KeyService: Hashable { case shodan, censys, urlscan }

    var body: some View {
        Form {
            if part != .ai { threatIntelSection }
            if part == .reputation, model.settings.threatIntelProvider == .none { accountsSection }
            if part == nil { openHashSection }
            if part == nil { knownFlawsSection }
            if part != .reputation { aiSection }
            if part == nil { analyzerSection }
        }
        .formStyle(.grouped)
        .onAppear(perform: noteKeySections)
        .onChange(of: model.features) { noteKeySections() }
        .onChange(of: model.settings.aiProvider) { keyDraft = "" }
        .onDisappear { if part == .ai, !keyDraft.isEmpty { saveKey() } }
    }

    private var showsKeys: Bool { model.settings.threatIntelProvider != .none }

    private func showsKeySection(_ service: KeyService) -> Bool { showsKeys || shownKeySections.contains(service) || hasKey(service) }

    private func hasKey(_ service: KeyService) -> Bool {
        switch service {
        case .shodan: model.features.shodan
        case .censys: model.features.censys
        case .urlscan: model.features.urlscan
        }
    }

    private func noteKeySections() {
        for service in [KeyService.shodan, .censys, .urlscan] where hasKey(service) { shownKeySections.insert(service) }
    }

    @ViewBuilder private var threatIntelSection: some View {
        mainProviderSection
        ForEach(Array(model.settings.threatIntelBackups.enumerated()), id: \.element.id) { index, account in
            backupSection(index: index, account: account)
        }
        if showsKeySection(.shodan) {
            Section(tr("Shodan")) {
                SecureField(tr("API key"), text: model.setting(\.shodanAPIKey), prompt: Text(tr("Optional, for looking up an address by hand")))
                    .infoHelp(tr("Optional. With a key, Look Up at Shodan sends the one public address you picked, only when you click."), more: tr("Optional. With a key, the Look Up at Shodan action sends the one public address you picked, and only when you click. eNGF makes no other request to Shodan."))
                ServiceLinksRow(links: .shodan)
            }
            .settingsAnchor("Shodan")
        }
        if showsKeySection(.censys) {
            Section(tr("Censys")) {
                SecureField(tr("Access token"), text: model.setting(\.censysToken), prompt: Text(tr("Optional, for looking up an address by hand")))
                    .infoHelp(tr("Optional. With a token, Look Up at Censys sends the one public address you picked, only when you click."), more: tr("Optional. With a token, the Look Up at Censys action sends the one public address you picked, and only when you click. eNGF makes no other request to Censys."))
                TextField(tr("Organization ID"), text: model.setting(\.censysOrganizationID), prompt: Text(tr("Optional")))
                    .infoHelp(tr("Optional organization that the Censys token belongs to"), more: tr("Optional. The Censys organization that the access token belongs to, if your account uses one."))
                ServiceLinksRow(links: .censys)
            }
            .settingsAnchor("Censys")
        }
        if showsKeySection(.urlscan) {
            Section(tr("urlscan.io")) {
                SecureField(tr("API key"), text: model.setting(\.urlscanAPIKey), prompt: Text(tr("Optional, for searching by hand")))
                    .infoHelp(tr("Optional. With a key, Look Up at urlscan.io searches for the one host name or address you picked, only when you click. Nothing is submitted for scanning."), more: tr("Optional. With a key, the Look Up at urlscan.io action searches for the one host name or address you picked, and only when you click. Nothing is submitted for scanning."))
                ServiceLinksRow(links: .urlscan)
            }
            .settingsAnchor("urlscan.io")
        }
        if showsKeys {
            Section {
                Menu(tr("Add Backup Provider"), systemImage: "plus") {
                    ForEach(unusedProviders, id: \.self) { provider in
                        Button(provider.title) { addBackup(provider) }
                    }
                        .help(tr("Use this provider when the main one has used up its quota or its key is refused"))
                }
                .disabled(unusedProviders.isEmpty)
                .infoHelp(tr("Add another reputation provider that is tried when the ones above it have used up their quota or refuse their key. It needs its own key. Addresses are sent to whichever provider takes the check."), more: tr("Adds another reputation provider that is tried when the ones above it have used up their quota or refuse their key. It needs its own key. Addresses are sent to whichever provider takes the check."))
            }
        }
    }

    private var knownFlawsSection: some View {
        Section(tr("Known Flaws")) {
            Toggle(tr("Check programs for known flaws"), isOn: model.setting(\.checksKnownFlaws))
                .infoHelp(tr("Compare Python, Node.js, OpenSSL and curl on this Mac with public lists of known flaws. The lists are downloaded whole, once a day. No name or version of a program is sent for this. Off by default."), more: tr("eNGF downloads the lists of Bitnami (Python and Node.js), curl, OpenSSL, CISA (flaws used in attacks) and endoflife.date (supported versions) whole, once a day, and compares them on this Mac with the versions it reads from the folders of the programs. No name or version of a program is sent for this. Any other program is checked only when you press Check Online in its details, with this on or off: NVD, and for packages of npm and programs built on Electron also OSV, then receive its name and version. A flaw in a library inside a program is not seen, and a program without a listed flaw is not proven safe. Apple's own programs are left out. Off by default."))
            if model.settings.checksKnownFlaws {
                LabeledContent(tr("Lists")) {
                    HStack(spacing: Theme.Spacing.s) {
                        if let failure = model.flawLists.failures.first {
                            Text(shown(failure)).foregroundStyle(Theme.attention)
                        } else {
                            Text(model.flawLists.updatedAt.map { tr("Updated \($0.formatted(date: .abbreviated, time: .shortened))") } ?? tr("Not downloaded yet")).foregroundStyle(.secondary)
                        }
                        Button(tr("Update Now")) { model.updateFlawLists() }.disabled(model.isRefreshingFlawLists)
                            .help(tr("Download all lists again"))
                    }
                }
                Toggle(tr("Ask about new servers of programs with a flaw used in attacks"), isOn: model.setting(\.asksNewServersOfFlawed))
                    .infoHelp(tr("When a program has a known flaw that is used in attacks, ask before it connects to a server it did not use before, also when a rule allows it. Off by default."), more: tr("When a program has a known flaw that is on CISA's list of flaws used in attacks, eNGF asks before it connects to a server it did not use before, also when a rule allows the connection. Allowing makes no rule, but the server counts as known from then on. Nothing is asked while eNGF is not running. Off by default."))
            }
        }
        .settingsAnchor("Known Flaws")
    }

    private var openHashSection: some View {
        Section(tr("OpenHash")) {
            Toggle(tr("Look up programs at OpenHash"), isOn: model.setting(\.lookUpPrograms))
                .infoHelp(tr("Allow Look Up at OpenHash to ask Atomdrift about a program. It receives the SHA-256 of the program's file and nothing else, only when you click. Off by default."), more: tr("With this on, Look Up at OpenHash in a program's details and in its alert asks Atomdrift's public record (api.atomdrift.org) what it knows about the program. It receives the SHA-256 of the program's file, never the file, and only when you click. Apple's own programs are not asked about. The answer can be wrong in both directions and changes no rule. Off by default."))
            if model.settings.lookUpPrograms || !model.settings.openHashToken.isEmpty {
                SecureField(tr("Token"), text: model.setting(\.openHashToken), prompt: Text(tr("Optional, for more lookups a day")))
                    .infoHelp(tr("Optional free token from Atomdrift, which allows more lookups a day. Without one, 2,048 a day are allowed."), more: tr("Optional. A free token from Atomdrift allows more lookups a day. Without one, 2,048 a day are allowed. The token is kept in the Keychain and sent to Atomdrift only."))
            }
            ServiceLinksRow(links: .openHash)
        }
        .settingsAnchor("OpenHash")
    }

    private var accountsSection: some View {
        Section(tr("Accounts")) {
            ForEach(ThreatIntelProvider.allCases.filter { $0 != .none }) { provider in
                LabeledContent(provider.title) { ServiceLinksRow(links: .of(provider)) }
                    .help(tr("Links to the service’s own pages for an account and a key. They open in your browser only when clicked, and eNGF sends nothing."))
            }
            LabeledContent(tr("Shodan")) { ServiceLinksRow(links: .shodan) }
                .help(tr("Links to the service’s own pages for an account and a key. They open in your browser only when clicked, and eNGF sends nothing."))
            LabeledContent(tr("Censys")) { ServiceLinksRow(links: .censys) }
                .help(tr("Links to the service’s own pages for an account and a key. They open in your browser only when clicked, and eNGF sends nothing."))
            LabeledContent(tr("urlscan.io")) { ServiceLinksRow(links: .urlscan) }
                .help(tr("Links to the service’s own pages for an account and a key. They open in your browser only when clicked, and eNGF sends nothing."))
        }
        .settingsAnchor("Accounts")
    }

    private var mainProviderSection: some View {
        Section {
            Picker(tr("Reputation provider"), selection: Binding(get: { model.settings.threatIntelProvider },
                                                             set: { model.chooseThreatProvider($0) })) {
                ForEach(ThreatIntelProvider.allCases) { provider in Text(provider.title).tag(provider) }
            }
                .infoHelp(tr("Where the reputation of a remote address is checked. Off by default. The remote address is sent to the provider you choose, and providers that need a key ask for it below."), more: tr("Chooses the service that rates remote addresses. Off by default. The remote address is sent to the provider you choose, and providers that need a key ask for it below. Backup providers and optional lookups appear once a provider is chosen."))
            if model.settings.threatIntelProvider.needsBaseURL {
                TextField(tr("Platform address"), text: model.setting(\.threatIntelBaseURL), prompt: Text(tr("http://opencti.local:8080")))
                    .infoHelp(tr("Address of your own OpenCTI platform. Checked addresses are sent there."), more: tr("The address of your own OpenCTI platform. Addresses that are checked are sent there, so enter a platform you run or trust."))
            }
            if model.settings.threatIntelProvider.needsAPIKey {
                SecureField(model.settings.threatIntelProvider == .opencti ? tr("API token") : tr("API key"), text: model.setting(\.threatIntelAPIKey))
                    .infoHelp(tr("Your key or token for this provider, used when addresses are checked"), more: tr("Your key or token for this provider. It is used when addresses are checked and is sent to that provider only."))
            }
            ServiceLinksRow(links: .of(model.settings.threatIntelProvider))
            if model.settings.threatIntelProvider != .none {
                Toggle(tr("Check new addresses automatically"), isOn: model.setting(\.checkNewAddressesAutomatically))
                    .infoHelp(tr("Ask the provider about each new remote address by itself, sending the address. Otherwise only when you ask. Off by default."), more: tr("eNGF asks the provider about each new remote address by itself, which sends that address to the provider. With this off, an address is checked only when you ask. Off by default."))
            }
            if model.settings.threatIntelProvider == .abuseipdb {
                Picker(tr("Account plan"), selection: model.setting(\.abuseIPDBDailyLimit)) {
                    ForEach(AppSettings.abuseIPDBPlans, id: \.limit) { plan in
                        Text(tr("\(plan.name) (\(plan.limit.formatted()) per day)")).tag(plan.limit)
                    }
                }
                    .infoHelp(tr("The number of AbuseIPDB checks per day that your account allows. eNGF counts its checks against it and stops checking for the rest of the day when it is reached. Needs an AbuseIPDB API key."), more: tr("The number of AbuseIPDB checks per day that your account allows. eNGF counts its checks against it and stops checking for the rest of the day when it is reached. Needs an AbuseIPDB API key."))
                LabeledContent(tr("Checks used today")) {
                    Text(tr("\(model.abuseIPDBChecksToday.formatted()) of \(model.settings.abuseIPDBDailyLimit.formatted())"))
                }
            }
            if model.settings.threatIntelProvider != .none, !model.settings.threatIntelBackups.isEmpty {
                LabeledContent(tr("In use now"), value: model.activeThreatAccount()?.provider.title ?? tr("None can take a check"))
            }
        } header: {
            Text(tr("Threat Intelligence"))
        }
        .settingsAnchor("Threat Intelligence")
    }

    private var unusedProviders: [ThreatIntelProvider] {
        let used = Set([model.settings.threatIntelProvider] + model.settings.threatIntelBackups.map(\.provider))
        return ThreatIntelProvider.allCases.filter { $0 != .none && !used.contains($0) }
    }

    private func addBackup(_ provider: ThreatIntelProvider) {
        model.updateSettingsFromWindow {
            $0.threatIntelBackups.append(ThreatIntelAccount(provider: provider, dailyLimit: provider == .abuseipdb ? AppSettings.abuseIPDBPlans[0].limit : nil))
        }
    }

    private func change(_ id: UUID, _ transform: @escaping (inout ThreatIntelAccount) -> Void) {
        model.updateSettingsFromWindow { settings in
            guard let i = settings.threatIntelBackups.firstIndex(where: { $0.id == id }) else { return }
            transform(&settings.threatIntelBackups[i])
        }
    }

    private func backupSection(index: Int, account: ThreatIntelAccount) -> some View {
        let id = account.id
        return Section {
            if account.provider.needsBaseURL {
                TextField(tr("Platform address"), text: Binding(get: { account.baseURL }, set: { v in change(id) { $0.baseURL = v } }),
                          prompt: Text(tr("http://opencti.local:8080")))
                              .infoHelp(tr("Address of your own OpenCTI platform. Checked addresses are sent there."), more: tr("The address of your own OpenCTI platform. Addresses that are checked are sent there, so enter a platform you run or trust."))
            }
            SecureField(account.provider == .opencti ? tr("API token") : tr("API key"),
                        text: Binding(get: { account.apiKey }, set: { v in change(id) { $0.apiKey = v } }))
                            .infoHelp(tr("Your key or token for this backup provider, used when addresses are checked"), more: tr("Your key or token for this backup provider. It is used when the provider takes a check and is sent to that provider only."))
            ServiceLinksRow(links: .of(account.provider))
            if account.provider == .abuseipdb {
                Picker(tr("Account plan"), selection: Binding(get: { account.dailyLimit ?? AppSettings.abuseIPDBPlans[0].limit },
                                                          set: { v in change(id) { $0.dailyLimit = v } })) {
                    ForEach(AppSettings.abuseIPDBPlans, id: \.limit) { plan in
                        Text(tr("\(plan.name) (\(plan.limit.formatted()) per day)")).tag(plan.limit)
                    }
                }
                    .infoHelp(tr("The number of AbuseIPDB checks per day that your account allows. eNGF counts its checks against it and stops checking for the rest of the day when it is reached. Needs an AbuseIPDB API key."), more: tr("The number of AbuseIPDB checks per day that your account allows. eNGF counts its checks against it and stops checking for the rest of the day when it is reached. Needs an AbuseIPDB API key."))
            }
            if account.isConfigured {
                LabeledContent(tr("Checks used today")) {
                    let used = model.threatChecksToday(account).formatted()
                    Text(account.dailyLimit.map { tr("\(used) of \($0.formatted())") } ?? used)
                }
            }
            Button(tr("Remove"), role: .destructive) {
                model.updateSettingsFromWindow { $0.threatIntelBackups.removeAll { $0.id == id } }
            }
                .help(tr("Remove this backup provider"))
        } header: {
            Text(tr("Backup \(index + 1): \(account.provider.title)"))
        }
    }

    private var analyzerSection: some View {
        Section(tr("Analyzer")) {
            LabeledContent(tr("Program for captures")) {
                HStack(spacing: Theme.Spacing.s) {
                    Text(model.settings.detonationAnalyzerPath.isEmpty ? tr("None") : model.settings.detonationAnalyzerPath)
                        .lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                    Button(tr("Choose…"), action: chooseAnalyzer)
                        .help(tr("Choose the program that captures of findings are handed to"))
                    if !model.settings.detonationAnalyzerPath.isEmpty {
                        Button(tr("Remove")) { model.updateSettingsFromWindow { $0.detonationAnalyzerPath = "" } }
                            .help(tr("Stop handing captures to a program"))
                    }
                }
            }
            .help(tr("The program the Capture button of a finding hands its flows to. eNGF saves the flows to a file first. An app is opened with that file; a command-line tool is run on it and its report is shown. None by default, and the Mac’s default app then opens the file. For the kinds with Capture on in Detections this happens by itself: a command-line tool is run, an app is not opened."))
        }
        .settingsAnchor("Analyzer")
    }

    private func chooseAnalyzer() {
        let panel = NSOpenPanel()
        panel.title = tr("Choose an Analyzer")
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runVisibly() == .OK, let url = panel.url else { return }
        model.updateSettingsFromWindow { $0.detonationAnalyzerPath = url.path }
    }

    private var aiSection: some View {
        Section {
            Toggle(tr("Explain connections with AI"), isOn: model.setting(\.aiExplanationsEnabled))
                .infoHelp(tr("Let a language model explain connections. Off by default, and used only when you click Explain, Recommend or Ask Again."), more: tr("Lets a language model explain connections. Off by default, and used only when you click Explain, Recommend or Ask Again. Where the request goes depends on the provider chosen below."))
            if model.settings.aiExplanationsEnabled {
                Toggle(tr("Show what is sent before asking"), isOn: model.setting(\.reviewsAIRequests))
                    .infoHelp(tr("Show what an AI request holds, and wait for Send, before it leaves."), more: tr("Before an AI request leaves, eNGF shows what it holds and waits for you to press Send. Turn it off to send requests at once."))
                Toggle(tr("Include the command line"), isOn: model.setting(\.aiIncludesCommandLine))
                    .infoHelp(tr("Add how the program was started to a question about an alert. Command lines can hold passwords."), more: tr("A question about an alert then also holds the command line of the program and the programs it was started from. Your home folder is written as ~. Command lines can hold passwords and keys, so keep Show what is sent before asking on, or use a model on this Mac. Off by default."))
                aiFields
            }
        } header: {
            Text(tr("AI Explanations"))
        }
        .settingsAnchor("AI Explanations")
    }

    @ViewBuilder private var aiFields: some View {
        let provider = model.settings.aiProvider
        Picker(tr("Provider"), selection: model.setting(\.aiProvider)) {
            ForEach(AIProvider.allCases, id: \.self) { Text($0.title).tag($0) }
        }
            .infoHelp(tr("Which model explains connections. The Apple on-device model and a server on this Mac keep everything on this Mac. The other providers receive the description of the connection and need your own key."), more: tr("Chooses which model explains connections. The Apple on-device model and a server on this Mac keep everything on this Mac. The other providers receive the description of the connection and need your own key."))
        if provider == .custom {
            TextField(tr("Model server address"), text: model.setting(\.aiEndpointURL), prompt: Text(tr("http://127.0.0.1:8000/v1")))
                .infoHelp(tr("Address of an OpenAI compatible server. The connection description is sent there."), more: tr("The address of an OpenAI compatible server. The description of the connection is sent there, so enter a server you run or trust."))
        }
        if provider == .apple {
            LabeledContent(tr("Status"), value: AppleOnDeviceModel.unavailableReason ?? tr("Ready"))
        }
        if provider.needsKey {
            LabeledContent(tr("API key")) {
                HStack {
                    SecureField(tr("API key"), text: $keyDraft, prompt: Text(model.aiKeyed.contains(provider) ? tr("Saved in Keychain") : tr("Paste a key")))
                        .labelsHidden()
                        .onSubmit(saveKey)
                        .infoHelp(tr("Your key for this provider. Save keeps it in the Keychain."), more: tr("Paste your key for this provider and press Save. It is kept in the Keychain and sent to the provider with each request you make."))
                    Button(tr("Save"), action: saveKey).disabled(keyDraft.isEmpty)
                        .help(tr("Keep the key in the Keychain"))
                    if model.aiKeyed.contains(provider) {
                        Button(tr("Remove")) { if model.inputGuard.allowsAction { model.setAIKey("", for: provider) } }
                            .help(tr("Delete the key from the Keychain"))
                    }
                }
            }
            .help(tr("Your key for this provider, kept in the Keychain. It is sent to the provider with each request you make, and the explanation features need it."))
        }
        ServiceLinksRow(links: .of(provider))
        if model.aiLeavesMac {
            Label(provider == .custom ? tr("What you ask about is sent to an address off this Mac") : tr("What you ask about is sent to \(provider.title)"),
                  systemImage: "exclamationmark.triangle")
                .foregroundStyle(Theme.attention)
        }
        if provider != .apple {
            LabeledContent(tr("Model##ai")) {
                HStack {
                    TextField(tr("Model##ai"), text: Binding(get: { model.aiModelName }, set: { model.setAIModelName($0) }),
                              prompt: Text(provider == .custom ? tr("leave empty for the server default") : tr("model name")))
                        .labelsHidden()
                        .infoHelp(tr("The model to use. With your own server, empty uses the server default."), more: tr("The name of the model that answers. With your own server, leaving it empty uses the server default. List Models and Choose can fill it in from what the provider offers."))
                    if let names = model.aiModelChoices[provider], !names.isEmpty {
                        Menu(tr("Choose")) {
                            ForEach(names, id: \.self) { name in Button(name) { model.setAIModelName(name) } }
                        }
                            .help(tr("Pick one of the models the provider listed"))
                        .fixedSize()
                    }
                    Button(tr("List Models")) { Task { await model.loadAIModels() } }
                        .disabled(provider.needsKey && !model.aiKeyed.contains(provider))
                        .help(tr("Ask the provider which models it offers"))
                }
            }
            .help(tr("The model that answers. Type its name, or use List Models and Choose to pick one the provider offers. Listing connects to the provider and needs its key where one is required."))
            if let problem = model.aiModelProblem { Text(problem).foregroundStyle(Theme.problem) }
        }
    }

    private func saveKey() {
        guard model.inputGuard.allowsAction else { return }
        model.setAIKey(keyDraft, for: model.settings.aiProvider)
        keyDraft = ""
    }
}
