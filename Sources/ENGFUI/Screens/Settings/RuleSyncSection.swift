import SwiftUI
import AppKit
import ENGFCore

struct RuleSyncSection: View {
    @Environment(AppModel.self) private var model
    @State private var offers: [SyncOffer] = []
    @State private var reviewing: SyncOffer?

    var body: some View {
        Section("Sync") {
            ForEach(model.settings.ruleSyncFolders, id: \.self) { path in
                LabeledContent {
                    Button("Remove") { model.removeSyncFolder(path) }
                } label: {
                    Text(path).lineLimit(1).truncationMode(.middle)
                }
            }
            HStack {
                Button("Add Folder…", action: chooseFolder)
                if !model.settings.ruleSyncFolders.isEmpty {
                    Button("Check Now") { Task { await refresh() } }
                }
            }
            if !model.settings.ruleSyncFolders.isEmpty {
                Picker("Share", selection: model.setting(\.ruleSyncIncludesSettings)) {
                    Text("Rules only").tag(false)
                    Text("Rules, profiles and settings").tag(true)
                }
            }
            if let problem = model.ruleSyncProblem { Text(problem).foregroundStyle(.red) }
            ForEach(offers) { offer in
                LabeledContent {
                    if offer.problem == nil { Button("Review…") { reviewing = offer } }
                } label: {
                    Text(offer.name)
                    if let problem = offer.problem {
                        Text(problem).foregroundStyle(.red)
                    } else {
                        Text(summary(offer))
                    }
                }
            }
        }
        .task(id: model.settings.ruleSyncFolders) { await refresh() }
        .onChange(of: model.settings.ruleSyncIncludesSettings) { Task { await refresh() } }
        .sheet(item: $reviewing) { offer in
            SyncReviewSheet(offer: offer) { apply in
                if apply { model.applySyncOffer(offer) }
                reviewing = nil
                Task { await refresh() }
            }
        }
    }

    private func summary(_ offer: SyncOffer) -> String {
        let parts = ["\(offer.added.count) new", "\(offer.changed.count) changed",
                     offer.addedProfiles.isEmpty ? nil : "\(offer.addedProfiles.count) profiles",
                     offer.changesSettings ? "settings" : nil,
                     offer.modified.formatted(.relative(presentation: .named))]
        return parts.compactMap(\.self).joined(separator: ", ")
    }

    private func refresh() async {
        await model.writeRuleSyncFiles()
        offers = await model.syncOffers()
    }

    private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.title = "Choose a Folder for Sync"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.addSyncFolder(url)
    }
}

private struct SyncReviewSheet: View {
    @Environment(AppModel.self) private var model
    let offer: SyncOffer
    let finish: (Bool) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.m) {
            Text("Rules from \(offer.name)").font(.title2.weight(.semibold))
            List {
                if !offer.added.isEmpty { Section("New") { ForEach(offer.added) { row($0) } } }
                if !offer.changed.isEmpty { Section("Changed") { ForEach(offer.changed) { row($0) } } }
            }
            HStack {
                Spacer()
                Button("Cancel") { finish(false) }.keyboardShortcut(.cancelAction)
                Button("Apply") { finish(true) }
            }
        }
        .padding(Theme.Spacing.l)
        .frame(width: 600, height: 460)
    }

    private func row(_ rule: Rule) -> some View {
        LabeledContent {
            Text([rule.action.rawValue.capitalized, rule.isPriority ? "priority" : nil, rule.isEnabled ? nil : "off",
                  rule.extras?.isEmpty == false ? "extra actions" : nil,
                  rule.scheduledAction.map { "\($0.title.lowercased()) on a schedule" } ?? (rule.scheduleID != nil ? "scheduled" : nil)]
                .compactMap(\.self).joined(separator: ", "))
                .foregroundStyle(rule.action == .allow ? Theme.attention : .secondary)
        } label: {
            Text(RuleSentence.make(rule, appGroups: offer.archive.appGroups + model.appGroups))
        }
    }
}
