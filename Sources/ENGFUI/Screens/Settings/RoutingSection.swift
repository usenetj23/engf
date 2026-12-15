import SwiftUI
import ENGFCore

struct RoutingSection: View {
    @Environment(AppModel.self) private var model
    @State private var showsAppPicker = false

    var body: some View {
        Section {
            Toggle("Route connections by rules", isOn: model.setting(\.routingEnabled))
                .infoHelp("Let Allow rules route or prioritize the connections they match. The transparent proxy of the filter extension runs only while a rule asks for it.", more: "Allows an Allow rule to route or prioritize the connections it matches. The transparent proxy of the filter extension runs only while a rule asks for it. The Status row below shows what the extension reports.")
            if model.settings.routingEnabled {
                LabeledContent("Status") {
                    Text(model.routingStatusText)
                        .foregroundStyle(model.routingState == .active ? Theme.allowed : .secondary)
                }
            }
            if model.routingKillSwitchUnguarded {
                Label("A rule blocks its connections when its route is unavailable, but routing is not running, so they leave directly",
                      systemImage: "exclamationmark.triangle.fill")
                    .foregroundStyle(Theme.attention)
            }
            Toggle(isOn: model.setting(\.callModeOn)) {
                Text("Call or game mode").foregroundStyle(model.settings.callModeOn ? Theme.attention : .primary)
            }
                .infoHelp("While on, new connections of the applications listed below are blocked.", more: "While this is on, new connections of the applications listed below are blocked, which frees bandwidth for a call or a game. Nothing is blocked while it is off.")
            LabeledContent("Blocked during calls") {
                Button("Add Application…") { showsAppPicker = true }
                    .help("Add an application whose new connections are blocked while call or game mode is on")
                    .popover(isPresented: $showsAppPicker, arrowEdge: .bottom) {
                        AppPickerPopover { candidate in
                            let ref = candidate.ref()
                            showsAppPicker = false
                            guard !model.settings.callModeApps.contains(ref) else { return }
                            model.updateSettingsFromWindow { $0.callModeApps.append(ref) }
                        }
                        .environment(model)
                    }
            }
            .help("The applications whose new connections are blocked while call or game mode is on. Add Application chooses one from the applications eNGF knows. Nothing is blocked while the mode is off.")
            ForEach(model.settings.callModeApps, id: \.self) { ref in
                LabeledContent(ref.name) {
                    Button("Remove") { model.updateSettingsFromWindow { $0.callModeApps.removeAll { $0 == ref } } }
                        .help("Take this application off the list")
                }
                .help("New connections of this application are blocked while call or game mode is on. Remove takes it off the list.")
            }
        } header: {
            Text("Routing")
        }
        .settingsAnchor("Routing")
    }
}
