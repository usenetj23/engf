import SwiftUI
import ENGFCore

struct ProfileSwitchingSection: View {
    @Environment(AppModel.self) private var model
    let profile: Profile
    @State private var typedNetwork = ""

    var body: some View {
        let bound = model.networks(of: profile.id)
        let isOn = profile.autoSwitch
        Section {
            Toggle("Activate on these networks", isOn: flag(\.autoSwitch))
                .infoHelp("Make this profile active when the Mac joins one of these networks", more: ProfileSwitching.help(
                    isBound: !bound.isEmpty, switchesAutomatically: model.settings.switchProfilesAutomatically))
            if !model.settings.switchProfilesAutomatically {
                LabeledContent("Automatic switching") { Text("Off in Settings").foregroundStyle(.secondary) }
            }
            LabeledContent("Current network") { Text(ProfileSwitching.currentNetwork(model.network)).foregroundStyle(.secondary) }
            schedule
            dataLimit
            Group { routerNetworks(bound) }
                .disabled(!isOn)
            Group { namedNetworks(isBound: !bound.isEmpty) }
                .disabled(!isOn || !bound.isEmpty)
                .help(bound.isEmpty ? "" : "A profile that uses networks by their router is not chosen by Wi-Fi name or Ethernet")
            Group {
                Toggle(isOn: optionalFlag(\.activatesOnHotspot)) { marked("Activate on a phone hotspot", connected: model.network.isExpensive) }
                Toggle(isOn: optionalFlag(\.activatesWithVPN)) { marked("Activate while a VPN is connected", connected: model.network.isVPNConnected) }
            }
            .disabled(!isOn)
            Toggle(isOn: optionalFlag(\.activatesWithoutVPN)) {
                tagged("Apply while no VPN is connected",
                       model.isNoVPNProfileInForce && model.noVPNProfile?.id == profile.id ? ("In force", .warning) : nil)
            }
            .disabled(!isOn)
        } header: {
            Text("Switch Automatically")
        }
    }


    private func flag(_ field: WritableKeyPath<Profile, Bool>) -> Binding<Bool> {
        Binding(get: { profile[keyPath: field] }, set: { on in model.editProfile(profile.id) { $0[keyPath: field] = on } })
    }

    private func optionalFlag(_ field: WritableKeyPath<Profile, Bool?>) -> Binding<Bool> {
        Binding(get: { profile[keyPath: field] == true }, set: { on in model.editProfile(profile.id) { $0[keyPath: field] = on ? true : nil } })
    }

    private func marked(_ title: String, connected: Bool) -> some View {
        tagged(title, connected ? ("Connected", .success) : nil)
    }

    private func tagged(_ title: String, _ tag: (text: String, tone: TagLabel.Tone)?) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            Text(title)
            if let tag { TagLabel(tag.text, tone: tag.tone) }
        }
    }


    @ViewBuilder private var schedule: some View {
        Picker("Schedule", selection: Binding(get: { profile.scheduleID }, set: { id in model.editProfile(profile.id) { $0.scheduleID = id } })) {
            Text("None").tag(UUID?.none)
            ForEach(model.schedules) { Text($0.name).tag(Optional($0.id)) }
        }
        if profile.scheduleID != nil {
            Toggle("Follow the schedule", isOn: Binding(get: { profile.isSchedulePaused != true },
                                                        set: { follow in model.editProfile(profile.id) { $0.isSchedulePaused = follow ? nil : true } }))
        }
    }


    @ViewBuilder private var dataLimit: some View {
        LimitField(title: "Activate after this much data a day", unit: LimitUnit.data, defaultValue: 5_000_000_000,
                   value: Binding(get: { profile.dailyDataLimit },
                                  set: { bytes in model.editProfile(profile.id) { $0.activatesAtDailyBytes = bytes } }))
            .help("Makes this profile active once this Mac has sent and received this much since midnight, the local network included, on any network and until the next midnight")
        if let cap = profile.dailyDataLimit {
            LabeledContent("Used today") {
                Text("\(Formatting.bytes(model.dataUsedToday)) of \(Formatting.bytes(cap))").tabularNumbers().foregroundStyle(.secondary)
            }
        }
    }


    @ViewBuilder private func routerNetworks(_ bound: Set<NetworkSignature>) -> some View {
        ForEach(bound.sorted { $0.title < $1.title }, id: \.self) { signature in
            ProfileNetworkLine(symbol: "network", name: signature.title, isConnected: model.network.signatures.contains(signature),
                               removeHelp: "Router \(signature.gatewayMAC)") { model.unbind(signature, from: profile.id) }
        }
        useThisNetwork(bound)
            .disabled(!model.canBindCurrentNetwork(to: profile.id))
            .help(profile.isFallback ? "The fallback applies to every network no profile knows" : "Recognise the networks this Mac is on now by their router")
    }

    @ViewBuilder private func useThisNetwork(_ bound: Set<NetworkSignature>) -> some View {
        if model.network.signatures.count < 2 {
            Button("Use This Network", systemImage: "plus") { model.bindCurrentNetwork(to: profile.id) }
        } else {
            let unbound = model.network.signatures.subtracting(bound).sorted { $0.title < $1.title }
            Menu("Use This Network", systemImage: "plus") {
                ForEach(unbound, id: \.self) { signature in
                    Button(ProfileSwitching.menuTitle(signature, owner: model.profile(boundTo: signature))) {
                        model.bindNetworks([signature], to: profile.id)
                    }
                }
                if !unbound.isEmpty { Divider() }
                Button("All Networks This Mac Is On") { model.bindCurrentNetwork(to: profile.id) }
            }
        }
    }


    @ViewBuilder private func namedNetworks(isBound: Bool) -> some View {
        let ssid = model.network.ssid
        ForEach(profile.wifiNetworks, id: \.self) { name in
            ProfileNetworkLine(symbol: "wifi", name: name, isConnected: name == ssid, removeHelp: "Remove “\(name)”") {
                model.editProfile(profile.id) { $0.wifiNetworks.removeAll { $0 == name } }
            }
        }
        Toggle(isOn: Binding(get: { profile.activatesOnEthernet && !isBound },
                             set: { on in model.editProfile(profile.id) { $0.activatesOnEthernet = on } })) {
            marked("Activate on Ethernet", connected: model.network.isEthernet)
        }
        ProfileWiFiAccessRow()
        HStack {
            TextField("Network name", text: $typedNetwork, prompt: Text("Add a Wi-Fi network by name"))
                .onSubmit(addTyped)
            Button("Add", action: addTyped)
                .disabled(typedNetwork.trimmingCharacters(in: .whitespaces).isEmpty)
        }
        Button("Add Current Network", systemImage: "plus") { model.addCurrentNetwork(to: profile.id) }
            .disabled(ssid.map(profile.wifiNetworks.contains) ?? true)
            .help(ssid.map { "Add “\($0)” to this profile" } ?? "Not connected to a Wi-Fi network")
    }

    private func addTyped() {
        let name = typedNetwork.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else { return }
        typedNetwork = ""
        if !profile.wifiNetworks.contains(name) { model.editProfile(profile.id) { $0.wifiNetworks.append(name) } }
    }
}

private struct ProfileNetworkLine: View {
    let symbol: String
    let name: String
    let isConnected: Bool
    let removeHelp: String
    let remove: () -> Void

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            Image(systemName: symbol).foregroundStyle(isConnected ? Theme.accent : Color.secondary).frame(width: 20)
            Text(name).lineLimit(1)
            if isConnected { TagLabel("Connected", tone: .success) }
            Spacer(minLength: 0)
            Button(action: remove) { Image(systemName: "minus.circle.fill").foregroundStyle(.secondary) }
                .buttonStyle(.plain)
                .accessibilityLabel("Remove network \(name)")
                .help(removeHelp)
        }
    }
}

private struct ProfileWiFiAccessRow: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if model.wifiNameAccess != .authorised {
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                Text("macOS only tells apps the Wi-Fi network name if they have Location access.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                if model.wifiNameAccess == .notDetermined {
                    Button("Allow Wi-Fi Name Access…") { model.requestWiFiNameAccess() }
                } else {
                    Button("Open Privacy Settings") { model.openLocationPrivacySettings() }
                }
            }
        }
    }
}

enum ProfileSwitching {
    static func currentNetwork(_ network: NetworkContext) -> String {
        switch (network.ssid, network.isEthernet) {
        case let (ssid?, true): "Ethernet and Wi-Fi “\(ssid)”"
        case let (ssid?, false): "Wi-Fi “\(ssid)”"
        case (nil, true): "Ethernet"
        case (nil, false): "No network detected"
        }
    }

    static func menuTitle(_ signature: NetworkSignature, owner: Profile?) -> String {
        owner.map { "\(signature.title) (now in \($0.name))" } ?? signature.title
    }

    static func help(isBound: Bool, switchesAutomatically: Bool) -> String {
        var sentences = ["When the Mac joins one of these networks, eNGF makes this profile active."]
        if isBound {
            sentences.append("This profile recognises its networks by their router, so Wi-Fi names and Ethernet do not select it.")
        }
        if !switchesAutomatically {
            sentences.append("Automatic switching is turned off in Settings, so these networks are not used.")
        }
        return sentences.joined(separator: " ")
    }
}
