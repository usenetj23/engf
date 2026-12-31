import SwiftUI
import ENGFCore

struct EncryptedDNSSection: View {
    @Environment(AppModel.self) private var model
    @State private var server = ""

    private var resolver: EncryptedDNS? { EncryptedDNS.parse(server) }

    private static let presets = DNSResolverPreset.all.filter { EncryptedDNS.parse($0.address) != nil }

    var body: some View {
        Section(tr("System Encrypted DNS")) {
            TextField(tr("Server"), text: $server, prompt: Text(tr("https://cloudflare-dns.com/dns-query or dns.quad9.net:853")))
                .help(tr("A DNS over HTTPS address (https://…/dns-query) or a DNS over TLS name with port 853. macOS uses it for every app once you enable it in System Settings. Lookups go to this server; DNS Protection, when on, takes the lookups first."))
            LabeledContent(tr("Public resolver")) {
                Menu(tr("Choose")) {
                    ForEach(Self.presets) { preset in
                        Button(preset.title) { server = preset.address }
                    }
                }
                .fixedSize()
                .infoHelp(tr("Fill in the address of a public encrypted resolver, then Save"), more: tr("Fills in the Server field with a public encrypted resolver. Press Save afterwards to offer it to macOS."))
            }
            LabeledContent(tr("Status")) {
                switch model.systemDNSState {
                case .none: Text(tr("Not set up, enter a server and Save")).foregroundStyle(.secondary)
                case .waiting: Text(tr("Enable it in System Settings, Network")).foregroundStyle(Theme.attention)
                case .active: Text(tr("In use")).foregroundStyle(Theme.allowed)
                }
            }
            .help(tr("Not set up: nothing saved. Saved: macOS lists it but waits for you to choose it in System Settings, Network, Filters (DNS). In use: macOS sends its lookups there."))
            HStack {
                if case .waiting = model.systemDNSState {
                    Button(tr("Open System Settings")) { model.openSystemSettings(.network) }
                        .help(tr("Choose eNGF under Network, Filters, DNS, to turn the resolver on"))
                }
                Spacer()
                if model.systemDNSState != .none {
                    Button(tr("Remove")) { Task { await model.setSystemDNS(nil, by: .window) } }
                        .help(tr("Take the resolver out of System Settings; macOS goes back to the network's DNS"))
                }
                Button(tr("Save")) { Task { await model.setSystemDNS(resolver, by: .window) } }
                    .disabled(resolver == nil)
                    .help(tr("Offer this resolver to macOS. Then enable it in System Settings, Network, Filters."))
            }
        }
        .settingsAnchor("System Encrypted DNS")
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            Task { await model.refreshSystemDNS() }
        }
        .task {
            await model.refreshSystemDNS()
            if case .waiting(let saved?) = model.systemDNSState { server = saved.text }
            if case .active(let saved?) = model.systemDNSState { server = saved.text }
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(15))
                await model.refreshSystemDNS()
            }
        }
    }
}
