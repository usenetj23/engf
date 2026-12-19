import SwiftUI
import ENGFCore

struct BlocklistUpdateReviewSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let listID: UUID
    @State private var review: StagedBlocklistReview?
    @State private var isLoading = true
    @State private var filter = ""
    @State private var showsRemoved = false
    @State private var added = TextList()
    @State private var removed = TextList()
    @State private var shown = 0

    private var name: String { model.blocklists.first { $0.id == listID }?.name ?? "List" }

    var body: some View {
        VStack(spacing: 0) {
            header
            Divider()
            Group {
                if let review {
                    content(review)
                } else if isLoading {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ContentUnavailableView("Update not available", systemImage: "tray")
                }
            }
            Divider()
            HStack {
                Button("Hold") { model.holdStagedUpdate(listID); dismiss() }
                    .help("Keep the current list and drop this update. The next download can hold a new one.")
                Spacer()
                Button("Close") { dismiss() }
                    .help("Close without deciding; the update stays held")
                Button("Apply") {
                    Task { await model.applyStagedUpdate(listID); dismiss() }
                }
                .keyboardShortcut(.defaultAction)
                .disabled(review == nil)
                .help("Replace the list's entries with this update")
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 620)
        .task {
            let found = await model.reviewStagedUpdate(listID)
            if let diff = found?.diff {
                (added, removed) = await Task.detached(priority: .userInitiated) { (TextList(diff.added, text: \.self), TextList(diff.removed, text: \.self)) }.value
            }
            review = found
            isLoading = false
        }
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 0) {
                Text("Review update: \(name)").font(.headline)
                if let s = model.stagedBlocklistUpdates[listID] {
                    Text("\(Formatting.count(s.added)) added, \(Formatting.count(s.removed)) removed")
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
            }
            Spacer()
            TextField("Filter entries", text: $filter)
                .textFieldStyle(.roundedBorder).frame(width: 200)
                .accessibilityLabel("Filter entries")
                .help("Show only added or removed entries that contain this text")
        }
        .padding(Theme.Spacing.l)
    }

    @ViewBuilder private func content(_ review: StagedBlocklistReview) -> some View {
        VStack(spacing: 0) {
            Picker("Entries", selection: $showsRemoved) {
                Text("Added (\(Formatting.count(review.diff.added.count)))").tag(false)
                Text("Removed (\(Formatting.count(review.diff.removed.count)))").tag(true)
            }
            .pickerStyle(.segmented).labelsHidden().padding(Theme.Spacing.m)
            TextListTable(texts: showsRemoved ? removed : added, version: showsRemoved ? 1 : 0, filter: filter, count: $shown)
            .frame(minHeight: 160)
            Divider()
            impact(review.impact)
        }
    }

    @ViewBuilder private func impact(_ apps: [BlocklistAppImpact]) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            Text("Newly blocked in the last \(AppModel.stagedImpactDays) days").font(.subheadline.weight(.semibold))
            if apps.isEmpty {
                Text("No allowed connection in the history would be blocked.").foregroundStyle(.secondary)
            } else {
                List(apps) { app in
                    DisclosureGroup {
                        ForEach(app.targets.prefix(50), id: \.name) { t in
                            HStack {
                                Text(t.name).font(.egMonoSmall).lineLimit(1)
                                Spacer()
                                Text(Formatting.count(t.connections)).tabularNumbers().foregroundStyle(.secondary)
                            }
                        }
                    } label: {
                        HStack {
                            Text(app.appName)
                            Spacer()
                            Text("\(Formatting.count(app.connections)) \(app.connections == 1 ? "connection" : "connections")")
                                .tabularNumbers().foregroundStyle(.secondary)
                        }
                    }
                }
                .frame(minHeight: 140)
            }
        }
        .padding(Theme.Spacing.m)
    }
}
