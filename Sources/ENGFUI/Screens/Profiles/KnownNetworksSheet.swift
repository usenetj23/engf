import SwiftUI
import ENGFCore

struct KnownNetworksSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if model.knownNetworks.isEmpty {
                ContentUnavailableView(tr("No Known Networks"), systemImage: "wifi.slash")
            } else {
                ListTable(model.knownNetworks, name: "knownNetworks", label: tr("Known networks"), columns: [
                    OutlineColumn(id: "network", title: tr("Network"), ideal: 240, min: 140, help: tr("Network this Mac has joined"), order: nil) { network in
                        CellContent(parts: [.text(network.signature.title)] + (network.isCurrent ? [.text(tr("Connected"), color: .secondaryLabelColor)] : []), help: network.signature.title)
                    },
                    OutlineColumn(id: "profile", title: tr("Profile"), ideal: 160, min: 90, order: KeyPathComparator(\.profileName)) { .text($0.profileName) },
                    OutlineColumn(id: "forget", title: "", ideal: 80, order: nil) { network in
                        CellContent(parts: [.link(tr("Forget"), font: .regular, .init(id: "forget", label: tr("Forget \(network.signature.title)")))])
                    },
                ], fill: "network", perform: { _, network in model.forgetNetwork(network.signature) })
            }
            Divider()
            HStack {
                Spacer()
                Button(tr("Done")) { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(Theme.Spacing.m)
        }
        .frame(minWidth: 520, minHeight: 320)
        .navigationTitle(tr("Known Networks"))
    }
}

struct UnknownNetworkSheet: View {
    @Environment(AppModel.self) private var model
    let question: UnknownNetworkQuestion

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text(tr("New Network")).font(.title2.weight(.semibold))
            Text(question.name.map { tr("This Mac joined \($0). Which profile applies here?") } ?? tr("This Mac joined a network no profile knows. Which profile applies here?"))
            VStack(alignment: .leading, spacing: Theme.Spacing.s) {
                ForEach(model.profiles.filter { !$0.isFallback && model.isHere($0.machineID) }.sorted { $0.sortOrder < $1.sortOrder }) { profile in
                    Button { model.answerUnknownNetwork(profile.id) } label: {
                        Label(profile.title, systemImage: profile.symbolName).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .disabled(!model.canBindCurrentNetwork(to: profile.id))
                }
            }
            HStack {
                Spacer()
                Button(tr("Not Now")) { model.answerUnknownNetwork(nil) }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(Theme.Spacing.sheet)
        .frame(width: 380)
    }
}
