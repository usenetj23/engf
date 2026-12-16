import SwiftUI
import UniformTypeIdentifiers
import ENGFCore

struct ProfileDetailView: View {
    let profileID: UUID
    @Binding var renameRequest: UUID?

    @Environment(AppModel.self) private var model
    @State private var showsIconPicker = false
    @State private var previewsImpact = false
    @State private var newNetwork = ""
    @State private var showsImporter = false

    private var profile: Profile? { model.profiles.first { $0.id == profileID } }

    var body: some View {
        if let profile {
            Form {
                identitySection(profile)
                behaviourSection(profile)
                automaticSection(profile)
                if model.settings.dnsProtectionEnabled { ProfileDNSSection(profile: profile) }
                fallbackSection(profile)
                groupsSection(profile)
                blocklistsSection(profile)
            }
            .formStyle(.grouped)
            .fileImporter(isPresented: $showsImporter, allowedContentTypes: [.text, .data]) { result in
                importList(result, into: profile.id)
            }
            .confirmationDialog(
                "Make “\(model.profiles.first(where: \.isFallback)?.name ?? "the fallback")” stricter?",
                isPresented: Binding(get: { model.networkFallbackOfferPending }, set: { if !$0 { model.answerFallbackOffer(makeStricter: false) } }),
                titleVisibility: .visible
            ) {
                Button("Discovery Only and Deny Incoming") { model.answerFallbackOffer(makeStricter: true) }
                Button("Leave as Is", role: .cancel) { model.answerFallbackOffer(makeStricter: false) }
            } message: {
                Text("A network no profile knows gets the fallback, and it trusts the local network.")
            }
        } else {
            ContentUnavailableView("Profile Not Found", systemImage: Route.profiles.symbolName)
        }
    }


    private func edit(_ change: (inout Profile) -> Void) {
        guard var p = profile else { return }
        change(&p)
        model.updateProfile(p)
    }


    private func identitySection(_ p: Profile) -> some View {
        let isActive = p.id == model.activeProfileID
        return Section {
            CommittedTextField("Name", value: p.name, prompt: "Profile name",
                               requestFocus: Binding(get: { renameRequest == p.id }, set: { if !$0 { renameRequest = nil } })) { name in
                edit { $0.name = name }
            }
            LabeledContent("Icon") {
                Button { showsIconPicker = true } label: {
                    HStack(spacing: Theme.Spacing.s) {
                        ProfileIconTile(symbol: p.symbolName, size: 26)
                        Image(systemName: "chevron.up.chevron.down").font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityLabel("Icon, \(ProfileAppearance.option(for: p.symbolName)?.title ?? p.symbolName)")
                .popover(isPresented: $showsIconPicker, arrowEdge: .bottom) { iconPicker(p) }
            }
            if !p.isFallback {
                MachineScopeToggle(machineID: p.machineID) { id in edit { $0.machineID = id } }
            }
            LabeledContent("Status") {
                if isActive {
                    Label("Active", systemImage: "checkmark.circle.fill").foregroundStyle(Theme.allowed)
                } else {
                    HStack {
                        Button("Preview Impact") { previewsImpact = true }.disabled(!model.isHere(p.machineID))
                            .help("Show which connections of the last \(ImpactPreview.days) days this profile would decide differently")
                        Button("Activate") { model.switchProfile(p.id, by: .user) }.disabled(!model.isHere(p.machineID))
                    }
                    .sheet(isPresented: $previewsImpact) {
                        ImpactPreviewSheet(title: "Impact of switching to \(p.name)") { await model.previewImpact(ofSwitchingTo: p) }
                    }
                }
            }
        } footer: {
            Text(isActive ? "This profile is in use now." : "Activating a profile applies its rule groups, blocklists and operating mode.")
        }
    }

    private func iconPicker(_ p: Profile) -> some View {
        LazyVGrid(columns: Array(repeating: GridItem(.fixed(44), spacing: Theme.Spacing.s), count: 4), spacing: Theme.Spacing.s) {
            ForEach(ProfileAppearance.options) { option in
                Button {
                    edit { $0.symbolName = option.symbol }
                    showsIconPicker = false
                } label: {
                    ProfileIconTile(symbol: option.symbol, size: 36)
                        .padding(4)
                        .overlay {
                            if option.symbol == p.symbolName {
                                RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Theme.accent, lineWidth: 2)
                            }
                        }
                }
                .buttonStyle(.plain)
                .accessibilityLabel(option.title)
                .accessibilityAddTraits(option.symbol == p.symbolName ? .isSelected : [])
                .help(option.title)
            }
        }
        .padding(Theme.Spacing.m)
    }


    private func behaviourSection(_ p: Profile) -> some View {
        Section {
            Picker("Unknown connections", selection: Binding(
                get: { p.mode },
                set: { newMode in edit { $0.mode = newMode } }
            )) {
                ForEach(OperatingMode.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)

            Picker("Incoming without a rule", selection: Binding(get: { p.incomingDefault }, set: { v in edit { $0.incomingDefault = v } })) {
                ForEach(IncomingDefault.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)

            Picker("Local network", selection: Binding(get: { p.trustsLocalNetwork }, set: { v in edit { $0.trustsLocalNetwork = v } })) {
                Text("Settings").tag(Bool?.none)
                Text("Trusted").tag(Bool?.some(true))
                Text("Discovery only").tag(Bool?.some(false))
            }
            .pickerStyle(.segmented)
        } header: {
            Text("Behaviour")
        } footer: {
            Text(p.mode.summary)
        }
    }


    private var currentNetworkText: String {
        if let ssid = model.network.ssid { return model.network.isEthernet ? "Ethernet and Wi-Fi “\(ssid)”" : "Wi-Fi “\(ssid)”" }
        return model.network.isEthernet ? "Ethernet" : "No network detected"
    }

    @ViewBuilder
    private func useNetworkControl(_ p: Profile, bound: Set<NetworkSignature>) -> some View {
        let current = model.network.signatures.subtracting(bound).sorted { $0.title < $1.title }
        if model.network.signatures.count < 2 {
            Button("Use This Network", systemImage: "plus") { model.bindCurrentNetwork(to: p.id) }
        } else {
            Menu("Use This Network", systemImage: "plus") {
                ForEach(current, id: \.self) { signature in
                    Button(networkMenuTitle(signature)) { model.bindNetworks([signature], to: p.id) }
                }
                if !current.isEmpty { Divider() }
                Button("All Networks This Mac Is On") { model.bindCurrentNetwork(to: p.id) }
            }
        }
    }

    private func networkMenuTitle(_ signature: NetworkSignature) -> String {
        guard let owner = model.profile(boundTo: signature) else { return signature.title }
        return "\(signature.title) (now in \(owner.name))"
    }

    private func automaticSection(_ p: Profile) -> some View {
        let isOn = p.autoSwitch
        let ssid = model.network.ssid
        let bound = model.networks(of: p.id)
        return Section {
            Toggle("Activate on these networks", isOn: Binding(get: { p.autoSwitch }, set: { v in edit { $0.autoSwitch = v } }))
            LabeledContent("Current network") { Text(currentNetworkText).foregroundStyle(.secondary) }
            Picker("Schedule", selection: Binding(get: { p.scheduleID }, set: { id in edit { $0.scheduleID = id } })) {
                Text("None").tag(UUID?.none)
                ForEach(model.schedules) { Text($0.name).tag(Optional($0.id)) }
            }
            if p.scheduleID != nil {
                Toggle("Follow the schedule", isOn: Binding(get: { p.isSchedulePaused != true }, set: { v in edit { $0.isSchedulePaused = v ? nil : true } }))
            }

            Group {
                ForEach(bound.sorted { $0.title < $1.title }, id: \.self) { signature in
                    HStack(spacing: Theme.Spacing.s) {
                        Image(systemName: "network").foregroundStyle(model.network.signatures.contains(signature) ? Theme.accent : Color.secondary).frame(width: 20)
                        Text(signature.title).lineLimit(1)
                        if model.network.signatures.contains(signature) { TagLabel("Connected", tone: .success) }
                        Spacer(minLength: 0)
                        Button {
                            model.unbind(signature, from: p.id)
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Remove network \(signature.title)")
                        .help("Router \(signature.gatewayMAC)")
                    }
                }
                useNetworkControl(p, bound: bound)
                    .disabled(!model.canBindCurrentNetwork(to: p.id))
                    .help(p.isFallback ? "The fallback applies to every network no profile knows" : "Recognise the networks this Mac is on now by their router")
            }
            .disabled(!isOn)

            Group {
                ForEach(p.wifiNetworks, id: \.self) { name in
                    HStack(spacing: Theme.Spacing.s) {
                        Image(systemName: "wifi").foregroundStyle(name == ssid ? Theme.accent : Color.secondary).frame(width: 20)
                        Text(name).lineLimit(1)
                        if name == ssid { TagLabel("Connected", tone: .success) }
                        Spacer(minLength: 0)
                        Button {
                            edit { $0.wifiNetworks.removeAll { $0 == name } }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("Remove network \(name)")
                        .help("Remove “\(name)”")
                    }
                }
                Toggle(isOn: Binding(get: { p.activatesOnEthernet && bound.isEmpty }, set: { v in edit { $0.activatesOnEthernet = v } })) {
                    HStack(spacing: Theme.Spacing.s) {
                        Text("Activate on Ethernet")
                        if model.network.isEthernet { TagLabel("Connected", tone: .success) }
                    }
                }
                wifiAccessRow
                HStack {
                    TextField("Network name", text: $newNetwork, prompt: Text("Add a Wi-Fi network by name"))
                        .onSubmit { addTyped(to: p) }
                    Button("Add") { addTyped(to: p) }
                        .disabled(newNetwork.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Button("Add Current Network", systemImage: "plus") { model.addCurrentNetwork(to: p.id) }
                .disabled(ssid == nil || (ssid.map { p.wifiNetworks.contains($0) } ?? false))
                .help(ssid.map { "Add “\($0)” to this profile" } ?? "Not connected to a Wi-Fi network")
            }
            .disabled(!isOn || !bound.isEmpty)
            .help(bound.isEmpty ? "" : "A profile that uses networks by their router is not chosen by Wi-Fi name or Ethernet")

            Group {
                Toggle(isOn: Binding(get: { p.activatesOnHotspot == true }, set: { v in edit { $0.activatesOnHotspot = v ? true : nil } })) {
                    HStack(spacing: Theme.Spacing.s) {
                        Text("Activate on a phone hotspot")
                        if model.network.isExpensive { TagLabel("Connected", tone: .success) }
                    }
                }
                Toggle(isOn: Binding(get: { p.activatesWithVPN == true }, set: { v in edit { $0.activatesWithVPN = v ? true : nil } })) {
                    HStack(spacing: Theme.Spacing.s) {
                        Text("Activate while a VPN is connected")
                        if model.network.isVPNConnected { TagLabel("Connected", tone: .success) }
                    }
                }
            }
            .disabled(!isOn)

            Toggle(isOn: Binding(get: { p.activatesWithoutVPN == true }, set: { v in edit { $0.activatesWithoutVPN = v ? true : nil } })) {
                HStack(spacing: Theme.Spacing.s) {
                    Text("Apply while no VPN is connected")
                    if model.isNoVPNProfileInForce, model.noVPNProfile?.id == p.id { TagLabel("In force", tone: .warning) }
                }
            }
            .disabled(!isOn)
        } header: {
            Text("Switch Automatically")
        } footer: {
            if !model.settings.switchProfilesAutomatically {
                Text("Automatic switching is turned off in Settings, so these networks are not used.")
            } else if !bound.isEmpty {
                Text("This profile recognises its networks by their router, so Wi-Fi names and Ethernet do not select it.")
            } else {
                Text("When the Mac joins one of these networks, eNGF makes this profile active.")
            }
        }
    }

    @ViewBuilder private var wifiAccessRow: some View {
        if model.wifiNameAccess != .authorised {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                Text("macOS only tells apps the Wi-Fi network name if they have Location access.")
                    .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                if model.wifiNameAccess == .notDetermined {
                    Button("Allow Wi-Fi Name Access…") { model.requestWiFiNameAccess() }
                } else {
                    Button("Open Privacy Settings") { model.openLocationPrivacySettings() }
                }
            }
        }
    }

    private func addTyped(to p: Profile) {
        let name = newNetwork.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        newNetwork = ""
        guard !p.wifiNetworks.contains(name) else { return }
        edit { $0.wifiNetworks.append(name) }
    }


    private func fallbackSection(_ p: Profile) -> some View {
        Section {
            Toggle("Use when no profile matches the network", isOn: Binding(
                get: { p.isFallback },
                set: { makeFallback in
                    if makeFallback { edit { $0.isFallback = true } } else { model.releaseFallback(p.id) }
                }
            ))
            .disabled(p.isFallback && model.profiles.count < 2)
        } header: {
            Text("Fallback")
        } footer: {
            if p.isFallback {
                Text("eNGF uses this profile on networks that no profile lists. There is always exactly one fallback: turning this off hands it to the first other profile.")
            } else if let other = model.profiles.first(where: \.isFallback) {
                Text("eNGF currently uses “\(other.name)” on unknown networks. Turning this on makes this profile the fallback instead.")
            }
        }
    }


    private func groupDetail(_ g: RuleGroup) -> String {
        let n = model.rules(in: g).count
        var parts = ["\(Formatting.count(n)) \(n == 1 ? "rule" : "rules")"]
        if !g.isEnabled { parts.append("turned off in Rules") }
        return parts.joined(separator: ", ")
    }

    private func groupsSection(_ p: Profile) -> some View {
        Section {
            if model.groups.isEmpty {
                Text("No rule groups yet. Create one on the Rules screen.").foregroundStyle(.secondary)
            }
            ForEach(model.groups) { g in
                Toggle(isOn: Binding(get: { p.enabledGroupIDs.contains(g.id) }, set: { v in model.setGroup(g.id, enabled: v, in: p.id) })) {
                    HStack(spacing: Theme.Spacing.m) {
                        Circle().fill(Theme.color(for: g.color)).frame(width: 9, height: 9).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                            Text(g.name)
                            Text(groupDetail(g)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                        }
                    }
                }
            }
        } header: {
            Text("Rule Groups")
        } footer: {
            Text("Only rules in the groups switched on here apply while this profile is active.")
        }
    }


    private func listDetail(_ l: Blocklist) -> String {
        var parts = ["\(Formatting.count(l.entryCount)) entries", l.sourceDescription]
        if !l.isEnabled { parts.append("turned off in Blocklists") }
        return parts.joined(separator: ", ")
    }

    private func blocklistsSection(_ p: Profile) -> some View {
        Section {
            if model.blocklists.isEmpty {
                Text("No blocklists yet.").foregroundStyle(.secondary)
            }
            ForEach(model.blocklists) { l in
                Toggle(isOn: Binding(get: { p.enabledBlocklistIDs.contains(l.id) }, set: { v in model.setBlocklist(l.id, enabled: v, in: p.id) })) {
                    HStack(spacing: Theme.Spacing.m) {
                        Image(systemName: "nosign").foregroundStyle(.secondary).frame(width: 16).accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                            Text(l.name)
                            Text(listDetail(l)).font(.caption).foregroundStyle(.secondary).tabularNumbers()
                        }
                    }
                }
            }
            Button("Import List File…", systemImage: "plus") { showsImporter = true }
        } header: {
            Text("Blocklists")
        } footer: {
            Text("One domain, address or range per line.")
        }
    }

    private func importList(_ result: Result<URL, any Error>, into profileID: UUID) {
        switch result {
        case .failure(let error):
            if (error as? CocoaError)?.code == .userCancelled { return }
            model.lastError = ModelError(title: "Couldn’t Open the File", message: error.localizedDescription)
        case .success(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            Task {
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do {
                    let list = try await model.importBlocklist(url: url)
                    model.setBlocklist(list.id, enabled: true, in: profileID)
                } catch {
                    model.lastError = ModelError(title: "Couldn’t Import “\(url.lastPathComponent)”", message: error.localizedDescription)
                }
            }
        }
    }
}

#Preview("Profile detail") {
    let model = AppModel.preview
    return ProfileDetailView(profileID: model.profiles.first?.id ?? UUID(), renameRequest: .constant(nil))
        .environment(model).frame(width: 560, height: 700)
}
