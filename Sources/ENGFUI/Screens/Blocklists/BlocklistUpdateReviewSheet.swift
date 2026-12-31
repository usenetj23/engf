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

    private var heldReason: String? { model.blocklist(listID)?.heldUpdateReason }
    private var name: String { model.blocklists.first { $0.id == listID }?.name ?? tr("List") }

    var body: some View {
        VStack(spacing: 0) {
            header
            if let heldReason {
                Label(ENGFCore.shown(heldReason), systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding([.horizontal, .bottom], Theme.Spacing.l)
            }
            Divider()
            Group {
                if let review {
                    content(review)
                } else if isLoading {
                    ProgressView().frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ContentUnavailableView(tr("Update not available"), systemImage: "tray")
                }
            }
            Divider()
            HStack {
                Button(tr("Hold")) { model.holdStagedUpdate(listID); dismiss() }
                    .help(tr("Keep the current list and drop this update. The next download can hold a new one."))
                Spacer()
                Button(tr("Close")) { dismiss() }
                    .help(tr("Close without deciding; the update stays held"))
                Button(tr("Apply")) {
                    guard let review else { return }
                    Task { if await model.applyStagedUpdate(listID, reviewed: review.receivedAt, by: .window) { dismiss() } }
                }
                .keyboardShortcut(heldReason == nil ? .defaultAction : nil)
                .disabled(review == nil)
                .help(tr("Replace the list's entries with this update"))
            }
            .padding(Theme.Spacing.m)
        }
        .listSheetFrame(width: Theme.Sheet.wide, idealHeight: 620)
        .task(id: model.stagedBlocklistUpdates[listID]?.receivedAt) {
            (review, isLoading) = (nil, true)
            let found = await model.reviewStagedUpdate(listID)
            let diff = found?.diff
            let lists = await Task.detached(priority: .userInitiated) { (TextList(diff?.added ?? [], text: \.self), TextList(diff?.removed ?? [], text: \.self)) }.value
            guard !Task.isCancelled else { return }
            (added, removed) = lists
            showsRemoved = Self.showsRemoved(showsRemoved, added: added.count, removed: removed.count)
            review = found
            isLoading = false
        }
    }

    static func showsRemoved(_ chosen: Bool, added: Int, removed: Int) -> Bool {
        chosen ? removed > 0 || added == 0 : added == 0 && removed > 0
    }

    private var header: some View {
        HStack {
            VStack(alignment: .leading, spacing: 0) {
                Text(tr("Review update: \(name)")).font(.headline)
                if let s = model.stagedBlocklistUpdates[listID] {
                    Text(tr("\(s.added) added, \(s.removed) removed"))
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
            }
            Spacer()
            TextField(tr("Filter entries"), text: $filter)
                .textFieldStyle(.roundedBorder).frame(width: 200)
                .accessibilityLabel(tr("Filter entries"))
                .help(tr("Show only added or removed entries that contain this text"))
        }
        .padding(Theme.Spacing.l)
    }

    @ViewBuilder private func content(_ review: StagedBlocklistReview) -> some View {
        VStack(spacing: 0) {
            Picker(tr("Entries"), selection: $showsRemoved) {
                Text(tr("Added (\(review.diff.added.count))")).tag(false)
                Text(tr("Removed (\(review.diff.removed.count))")).tag(true)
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
            Text(tr("Would be newly blocked (last \(AppModel.stagedImpactDays) days)")).font(.subheadline.weight(.semibold))
            if apps.isEmpty {
                Text(tr("No allowed connection in the history would be blocked.")).foregroundStyle(.secondary)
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
                            Text(tr("\(app.connections) connections"))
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
