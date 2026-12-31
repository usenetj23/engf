import SwiftUI
import ENGFCore

struct ConnectionSearchSuggestions: View {
    @Environment(AppModel.self) private var model
    let text: String
    var fields = AppModel.searchFields
    var offersSaved = false

    var body: some View {
        if text.trimmingCharacters(in: .whitespaces).isEmpty {
            if offersSaved, !model.savedSearches.isEmpty {
                Section(tr("Saved Searches")) {
                    ForEach(model.savedSearches) { search in
                        Label(search.name, systemImage: "star").searchCompletion(AppModel.savedSearchCompletion(search))
                    }
                }
            }
            if offersSaved, !model.recentSearches.isEmpty {
                Section(tr("Recent Searches")) {
                    ForEach(model.recentSearches, id: \.self) { text in
                        Label(text, systemImage: "clock.arrow.circlepath").searchCompletion(text)
                    }
                }
            }
            Section(tr("Network")) {
                ForEach(["network:lan", "-network:lan"], id: \.self) { Text($0).searchCompletion($0 + " ") }
            }
            Section(tr("Search by")) {
                ForEach(fields, id: \.self) { Text(verbatim: "\($0.rawValue):").searchCompletion("\($0.rawValue):") }
            }
        } else {
            ForEach(model.searchCompletions(for: text, in: fields)) { completion in
                Text(completion.label).searchCompletion(completion.text)
            }
        }
    }
}

struct MonitorSavedSearchesMenu: View {
    @Environment(AppModel.self) private var model
    @State private var isSaving = false

    var body: some View {
        Menu {
            Button(tr("Save Search…"), systemImage: "star") { isSaving = true }
                .disabled(!model.canSaveMonitorSearch)
            if !model.savedSearches.isEmpty {
                Section(tr("Saved Searches")) {
                    ForEach(model.savedSearches) { search in
                        Button(search.details.isEmpty ? search.name : "\(search.name) (\(search.details))") { model.applySavedSearch(search) }
                    }
                }
            }
            if !model.recentSearches.isEmpty {
                Section(tr("Recent Searches")) {
                    ForEach(model.recentSearches, id: \.self) { text in
                        Button(text) { model.searchText = text }
                    }
                }
            }
            if !model.savedSearches.isEmpty || !model.recentSearches.isEmpty { Divider() }
            if !model.savedSearches.isEmpty {
                Menu(tr("Remove Saved Search")) {
                    ForEach(model.savedSearches) { search in
                        Button(search.name) { model.removeSavedSearch(search.id) }
                    }
                }
            }
            if !model.recentSearches.isEmpty {
                Button(tr("Clear Recent Searches")) { model.clearRecentSearches() }
            }
        } label: {
            Label(tr("Saved Searches"), systemImage: model.savedSearches.isEmpty ? "star" : "star.fill")
        }
        .help(tr("Saved Searches"))
        .sheet(isPresented: $isSaving) { SaveSearchSheet() }
    }
}

private struct SaveSearchSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var withPeriod = true

    private var filters: String {
        var parts: [String] = []
        if model.monitorFilter.isActive { parts.append(FilterSummary.text(model.monitorFilter)) }
        parts += [model.viewScope.app?.name, model.viewScope.country?.name].compactMap { $0 }
        return parts.joined(separator: ", ")
    }

    var body: some View {
        Form {
            let query = ConnectionQuery.parse(model.searchText).text
            if !query.isEmpty { LabeledContent(tr("Search"), value: query) }
            if !filters.isEmpty { LabeledContent(tr("Filters"), value: filters) }
            TextField(tr("Name"), text: $name)
            Toggle(tr("Save the period too (\(model.monitorRange.title))"), isOn: $withPeriod)
        }
        .formStyle(.grouped)
        .frame(width: 420)
        .toolbar {
            ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
            ToolbarItem(placement: .confirmationAction) {
                Button(tr("Save")) {
                    if model.saveMonitorSearch(name: name, withPeriod: withPeriod) { dismiss() }
                }
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
    }
}
