import SwiftUI
import ENGFCore

struct DeviceNameButton: View {
    @Environment(AppModel.self) private var model
    let address: String
    @Binding var names: [AppModel.DeviceName]?
    @State private var isAsking = false
    @State private var isConfirming = false

    var body: some View {
        Button { needsRules ? isConfirming = true : ask(addingRules: false) } label: {
            if isAsking { ProgressView().controlSize(.small) } else { Image(systemName: "text.magnifyingglass") }
        }
        .buttonStyle(.borderless)
        .help(tr("Look Up Name")).accessibilityLabel(tr("Look up name"))
        .disabled(isAsking || IPAddress(address) == nil)
        .confirmationDialog(tr("Let eNGF ask the local network?"), isPresented: $isConfirming) {
            Button(tr("Add Rules and Ask")) { ask(addingRules: true) }
            Button(tr("Cancel"), role: .cancel) {}
        } message: {
            Text(tr("This adds the rule group “\(shown(LanScanRule.groupName))”, which lets eNGF connect to the local network."))
        }
    }

    private var needsRules: Bool { model.isOnAttachedNetwork(address) && !model.hasLANScanRules }

    private func ask(addingRules: Bool) {
        if addingRules { model.addLANScanRules() }
        isAsking = true
        let asked = address
        Task {
            if addingRules { try? await Task.sleep(for: .seconds(2)) }
            let found = await model.deviceNames(of: asked)
            if asked == address { names = found }
            isAsking = false
        }
    }
}

struct DeviceNameRows: View {
    @Binding var names: [AppModel.DeviceName]?
    let use: (String) -> Void

    var body: some View {
        if let found = names {
            if found.isEmpty { Text(tr("No name found")).foregroundStyle(.secondary) }
            ForEach(found) { item in
                LabeledContent("\(item.name) (\(item.source))") {
                    Button(tr("Use")) { use(item.name); names = nil }
                }
            }
        }
    }
}
