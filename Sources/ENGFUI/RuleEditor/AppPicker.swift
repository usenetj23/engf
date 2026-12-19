import ENGFCore
import SwiftUI

struct AppPickerPopover: View {
    @Environment(AppModel.self) private var model
    let onPick: (AppCandidate) -> Void

    @State private var query = ""
    @State private var running: [AppCandidate] = []
    @State private var installed: [AppCandidate]?

    var body: some View {
        let groups = groups
        VStack(spacing: 0) {
            TextField("Search applications", text: $query)
                .padding(Theme.Spacing.s)
                .textFieldStyle(.roundedBorder)
            List {
                ForEach(groups) { group in
                    Section(group.title) {
                        ForEach(group.items) { candidate in
                            Button { onPick(candidate) } label: { AppPickerRow(candidate: candidate, detail: group.details[candidate.id]) }
                                .buttonStyle(.plain)
                        }
                    }
                }
            }
            .listStyle(.plain)
            .overlay {
                if groups.isEmpty { nothingListed }
            }
            Divider()
            Button("Choose…") {
                if let file = AppCatalog.chooseFile() { onPick(file) }
            }
            .help("Pick an application or command-line tool from disk")
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(Theme.Spacing.s)
        }
        .frame(width: 360, height: 420)
        .task {
            running = AppCatalog.running()
            let found = await Task.detached(priority: .userInitiated) { AppCatalog.installed() }.value
            installed = found
        }
    }

    @ViewBuilder private var nothingListed: some View {
        if installed == nil {
            ProgressView().controlSize(.small)
        } else {
            ContentUnavailableView.search(text: query)
        }
    }

    private var groups: [AppPickerGroup] {
        let seen = model.applications().map { AppCandidate(identity: $0.app) }
        let sources = [("Running", running), ("Seen by eNGF", seen), ("Installed", installed ?? [])]
        var listed = Set<String>()
        let found = sources.compactMap { title, candidates -> (String, [AppCandidate])? in
            let items = candidates.filter { matches($0) && listed.insert($0.id).inserted }
                .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            return items.isEmpty ? nil : (title, items)
        }
        let details = Self.details(of: found.flatMap(\.1))
        return found.map { AppPickerGroup(title: $0.0, items: $0.1, details: details) }
    }

    nonisolated static func details(of items: [AppCandidate]) -> [String: String] {
        let byName = Dictionary(grouping: items, by: \.name)
        var out: [String: String] = [:]
        for item in items {
            let namesakes = byName[item.name] ?? []
            guard namesakes.count > 1, let path = item.path else {
                if let bundleID = item.bundleID { out[item.id] = bundleID }
                continue
            }
            let sharedPath = namesakes.contains { $0.id != item.id && $0.path == path }
            let shown = (path as NSString).abbreviatingWithTildeInPath
            out[item.id] = sharedPath ? [shown, item.bundleID].compactMap(\.self).joined(separator: ", ") : shown
        }
        return out
    }

    private func matches(_ candidate: AppCandidate) -> Bool {
        let text = query.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return true }
        return [candidate.name, candidate.bundleID ?? ""].contains { $0.localizedCaseInsensitiveContains(text) }
    }
}

private struct AppPickerGroup: Identifiable {
    let title: String
    let items: [AppCandidate]
    let details: [String: String]
    var id: String { title }
}

private struct AppPickerRow: View {
    let candidate: AppCandidate
    let detail: String?

    private var initial: String {
        candidate.name.first.map { String($0).uppercased() } ?? "?"
    }

    var body: some View {
        HStack(spacing: Theme.Spacing.s) {
            AppIconTile(name: candidate.name, letter: initial, tileHex: candidate.tileHex, bundleID: candidate.bundleID,
                        path: candidate.path, size: 20)
            Text(candidate.name).lineLimit(1)
            Spacer(minLength: 0)
            if let detail {
                Text(detail).font(.caption2).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
            }
        }
        .contentShape(Rectangle())
    }
}
