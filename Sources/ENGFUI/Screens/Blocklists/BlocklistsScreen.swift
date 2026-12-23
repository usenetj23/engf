import ENGFCore
import SwiftUI
import UniformTypeIdentifiers

struct BlocklistsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var isInspectorShown = true
    @State private var browsedList: UUID?
    @State private var listToRemove: UUID?
    @State private var isDropping = false
    @State private var pendingImports = 0

    var body: some View {
        @Bindable var model = model
        let _ = model.statisticsRevision
        content(selection: $model.selectedBlocklistID)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .overlay { if isDropping { DropToImportHighlight() } }
            .dropDestination(for: URL.self) { urls, _ in
                importFiles(urls)
                return true
            } isTargeted: { isDropping = $0 }
            .columnInspector(isPresented: $isInspectorShown) {
                BlocklistInspector(listID: model.selectedBlocklistID) { listToRemove = $0 }
            }
            .modifier(BlocklistRemovalDialog(listID: $listToRemove))
            .sheet(isPresented: $browsedList.isPresent()) {
                if let browsedList { BlocklistEntriesSheet(listID: browsedList) }
            }
            .sheet(isPresented: $model.reviewedBlocklistID.isPresent()) {
                if let id = model.reviewedBlocklistID { BlocklistUpdateReviewSheet(listID: id) }
            }
            .navigationTitle(Route.blocklists.title)
            .navigationSubtitle(subtitle)
            .toolbar { toolbar }
    }

    @ViewBuilder private func content(selection: Binding<UUID?>) -> some View {
        if model.blocklists.isEmpty {
            noLists
        } else {
            VStack(spacing: Theme.Spacing.m) {
                BlocklistCheckCard(onShowList: reveal)
                BlocklistTable(lists: shownLists, selection: selection, onRemove: { listToRemove = $0 }, onShowDetails: browse)
            }
            .padding(Theme.Spacing.screen)
        }
    }


    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        if pendingImports > 0 || !model.refreshingBlocklistIDs.isEmpty {
            let activity = pendingImports > 0 ? "Importing" : "Updating subscribed lists"
            ToolbarStatusItem {
                ProgressView().controlSize(.small).help(activity).accessibilityLabel(activity)
            }
        }
        if !model.stagedBlocklistUpdates.isEmpty {
            ToolbarItem(placement: .primaryAction) { updatesToReview }
        }
        ToolbarItemGroup(placement: .primaryAction) {
            Button("Subscribe to List…", systemImage: "link.badge.plus", action: askForSubscription)
                .help("Subscribe to a list on the web that eNGF keeps up to date")
            Button("Import List…", systemImage: "square.and.arrow.down", action: chooseFilesToImport)
                .keyboardShortcut("o")
                .help("Import a text file of domains, addresses or ranges")
            Button("Inspector", systemImage: "sidebar.right") { isInspectorShown.toggle() }
                .help(isInspectorShown ? "Hide Inspector" : "Show Inspector")
                .accessibilityLabel(isInspectorShown ? "Hide inspector" : "Show inspector")
        }
    }

    private var updatesToReview: some View {
        let waiting = model.blocklists.filter { model.stagedBlocklistUpdates[$0.id] != nil }
        return Menu {
            ForEach(waiting) { list in
                Button(list.name) { model.reviewedBlocklistID = list.id }
            }
        } label: {
            Label("\(waiting.count) \(waiting.count == 1 ? "update" : "updates") to review", systemImage: "tray.full")
        }
        .help("Downloaded list updates held back until you apply them")
    }

    private var subtitle: String {
        let totals = model.blocklistTotals
        if totals.lists == 0 { return "No lists" }
        let enabled = model.blocklists.count(where: \.isEnabled)
        let lists = totals.lists == 1 ? "list" : "lists"
        return "\(enabled) of \(totals.lists) \(lists) on, \(Formatting.count(totals.activeEntries)) active entries, \(Formatting.count(totals.blockedToday)) blocked today"
    }


    private var shownLists: [Blocklist] { Blocklist.shown(model.blocklists, search: model.searchText) }

    private func reveal(_ id: UUID) {
        model.selectedBlocklistID = id
        isInspectorShown = true
    }

    private func browse(_ id: UUID) {
        reveal(id)
        browsedList = id
    }

    private var noLists: some View {
        ContentUnavailableView {
            Label("No Blocklists", systemImage: "shield.lefthalf.filled")
        } description: {
            Text("Subscribe to a list on the web, import a text file with one domain, address or range per line, or drop a file here.")
        } actions: {
            Button("Subscribe to List…", action: askForSubscription)
                .buttonStyle(.borderedProminent).controlSize(.large)
            Button("Import List…", action: chooseFilesToImport)
                .controlSize(.large)
            if !model.hasTrackerList && !model.trackerCatalog.isEmpty {
                Button("Add Known Trackers") {
                    model.setTrackerListEnabled(true)
                    reveal(TrackerCatalog.listID)
                }
                .controlSize(.large)
            }
        }
    }


    private func askForSubscription() { model.blocklistSubscribeRequested = true }

    private func chooseFilesToImport() { importFiles(BlocklistFiles.chooseFiles()) }

    private func importFiles(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        pendingImports += 1
        Task {
            for url in urls {
                guard url.isFileURL else {
                    model.fail("Couldn’t import “\(url.absoluteString)”", "Only files on this Mac can be imported.")
                    continue
                }
                let isScoped = url.startAccessingSecurityScopedResource()
                do { reveal(try await model.importBlocklist(url: url).id) } catch {
                    model.fail("Couldn’t import “\(url.lastPathComponent)”", error.localizedDescription)
                }
                if isScoped { url.stopAccessingSecurityScopedResource() }
            }
            pendingImports -= 1
        }
    }
}

private struct DropToImportHighlight: View {
    private var shape: RoundedRectangle { RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous) }

    var body: some View {
        shape.strokeBorder(Theme.accent, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
            .background(Theme.accent.opacity(0.06), in: shape)
            .padding(Theme.Spacing.s)
            .overlay {
                Label("Drop to Import", systemImage: "square.and.arrow.down").font(.title3.weight(.semibold)).foregroundStyle(Theme.accent)
            }
            .allowsHitTesting(false)
    }
}

private struct BlocklistRemovalDialog: ViewModifier {
    @Environment(AppModel.self) private var model
    @Binding var listID: UUID?

    private func list(_ id: UUID?) -> Blocklist? { model.blocklists.first { $0.id == id } }

    func body(content: Content) -> some View {
        content.confirmationDialog(list(listID).map { "Remove “\($0.name)”?" } ?? "Remove list?", isPresented: $listID.isPresent(),
                                   titleVisibility: .visible, presenting: listID) { id in
            Button("Remove List", role: .destructive) { model.removeBlocklist(id, by: .window) }
            Button("Cancel", role: .cancel) {}
        } message: { id in
            Text(list(id).map { $0.removalConsequences(exceptions: model.exceptions(for: $0).count) } ?? "")
        }
    }
}

#Preview("Blocklists") { BlocklistsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
