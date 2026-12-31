import SwiftUI
import ENGFCore

struct ExitCountryFields: View {
    @Binding var draft: RuleDraft

    var body: some View {
        Toggle(tr("Only when leaving through chosen countries"), isOn: Binding(
            get: { draft.exitCountries != nil },
            set: { draft.exitCountries = $0 ? (draft.exitCountries ?? []) : nil }))
            .help(tr("Block this rule's connections unless the public address the Mac leaves from is in one of the chosen countries. The address is looked up while any rule uses this, see Settings, Protection."))
        if let codes = draft.exitCountries {
            CountryPicker(selected: codes) { draft.toggleExitCountry($0) }
            Picker(tr("When the exit country is unknown"), selection: $draft.exitUnknown) {
                ForEach(WhenExitUnknown.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .pickerStyle(.segmented)
            .help(tr("Block keeps the connection from leaving until the exit country is known, which is the safe choice. Allow lets it through while the lookup has no answer."))
        }
    }
}
