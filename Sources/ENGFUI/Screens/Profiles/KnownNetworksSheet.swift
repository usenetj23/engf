import SwiftUI
import ENGFCore

struct KnownNetworksSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            if model.knownNetworks.isEmpty {
                ContentUnavailableView("No Known Networks", systemImage: "wifi.slash")
            } else {
                Table(model.knownNetworks) {
                    TableColumn("Network") { network in
                        HStack {
                            Text(network.signature.title)
                            if network.isCurrent { Text("Connected").foregroundStyle(.secondary) }
                        }
                    }
                    TableColumn("Profile", value: \.profileName)
                    TableColumn("") { network in
                        Button("Forget") { model.forgetNetwork(network.signature) }
                    }.width(80)
                }
            }
            Divider()
            HStack {
                Spacer()
                Button("Done") { dismiss() }.keyboardShortcut(.defaultAction)
            }
            .padding(12)
        }
        .frame(minWidth: 520, minHeight: 320)
        .navigationTitle("Known Networks")
    }
}

struct UnknownNetworkSheet: View {
    @Environment(AppModel.self) private var model
    let question: UnknownNetworkQuestion

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("New Network").font(.title2.weight(.semibold))
            Text(question.name.map { "This Mac joined \($0). Which profile applies here?" } ?? "This Mac joined a network no profile knows. Which profile applies here?")
            VStack(alignment: .leading, spacing: 8) {
                ForEach(model.profiles.filter { !$0.isFallback && model.isHere($0.machineID) }.sorted { $0.sortOrder < $1.sortOrder }) { profile in
                    Button { model.answerUnknownNetwork(profile.id) } label: {
                        Label(profile.name, systemImage: profile.symbolName).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .disabled(!model.canBindCurrentNetwork(to: profile.id))
                }
            }
            HStack {
                Spacer()
                Button("Not Now") { model.answerUnknownNetwork(nil) }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(width: 380)
    }
}
