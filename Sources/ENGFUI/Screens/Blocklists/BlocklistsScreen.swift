import SwiftUI
import UniformTypeIdentifiers
import ENGFCore

struct BlocklistsScreen: View {
    @Environment(AppModel.self) private var model
    @State private var sortOrder = [KeyPathComparator(\Blocklist.sortOrder)]
    @State private var showsInspector = true
    @State private var entriesOf: UUID?
    @State private var removalTarget: UUID?
    @State private var whereUsed: WhereUsedItem?
    @State private var isDropTargeted = false
    @State private var importsInFlight = 0

    var body: some View {
        @Bindable var model = model
        let _ = model.statisticsRevision
        let lists = visibleLists

        Group {
            if model.blocklists.isEmpty {
                emptyState
            } else {
                VStack(spacing: Theme.Spacing.m) {
                    BlocklistCheckCard(onShowList: show)
                    table(lists, selection: $model.selectedBlocklistID)
                }
                .padding(Theme.Spacing.screen)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay { dropHighlight }
        .dropDestination(for: URL.self) { urls, _ in
            importFiles(urls)
            return true
        } isTargeted: { isDropTargeted = $0 }
        .columnInspector(isPresented: $showsInspector) {
            BlocklistInspector(listID: model.selectedBlocklistID, onRemove: { removalTarget = $0 })
        }
        .confirmationDialog(removalTitle, isPresented: Binding(get: { removalTarget != nil }, set: { if !$0 { removalTarget = nil } }),
                            titleVisibility: .visible, presenting: removalTarget) { id in
            Button("Remove List", role: .destructive) { model.removeBlocklist(id) }
            Button("Cancel", role: .cancel) {}
        } message: { id in
            Text(removalMessage(id))
        }
        .sheet(isPresented: Binding(get: { entriesOf != nil }, set: { if !$0 { entriesOf = nil } })) {
            if let entriesOf { BlocklistEntriesSheet(listID: entriesOf) }
        }
        .sheet(isPresented: Binding(get: { model.reviewedBlocklistID != nil }, set: { if !$0 { model.reviewedBlocklistID = nil } })) {
            if let id = model.reviewedBlocklistID { BlocklistUpdateReviewSheet(listID: id) }
        }
        .navigationTitle(Route.blocklists.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            if importsInFlight > 0 || !model.refreshingBlocklistIDs.isEmpty {
                ToolbarStatusItem {
                    ProgressView().controlSize(.small)
                        .help(importsInFlight > 0 ? "Importing" : "Updating subscribed lists")
                        .accessibilityLabel(importsInFlight > 0 ? "Importing" : "Updating subscribed lists")
                }
            }
            if !model.stagedBlocklistUpdates.isEmpty {
                ToolbarItem(placement: .primaryAction) { reviewMenu }
            }
            ToolbarItemGroup(placement: .primaryAction) {
                Button("Subscribe to List…", systemImage: "link.badge.plus") { chooseSubscription() }
                    .help("Subscribe to a list on the web that eNGF keeps up to date")
                Button("Import List…", systemImage: "square.and.arrow.down") { chooseAndImport() }
                    .keyboardShortcut("o")
                    .help("Import a text file of domains, addresses or ranges")
                Button("Inspector", systemImage: "sidebar.right") { showsInspector.toggle() }
                    .help(showsInspector ? "Hide Inspector" : "Show Inspector")
                    .accessibilityLabel(showsInspector ? "Hide inspector" : "Show inspector")
            }
        }
    }

    private var reviewMenu: some View {
        let staged = model.blocklists.filter { model.stagedBlocklistUpdates[$0.id] != nil }
        return Menu {
            ForEach(staged) { list in
                Button(list.name) { model.reviewedBlocklistID = list.id }
            }
        } label: {
            Label("\(staged.count) \(staged.count == 1 ? "update" : "updates") to review", systemImage: "tray.full")
        }
        .help("Downloaded list updates held back until you apply them")
    }


    private var subtitle: String {
        let t = model.blocklistTotals
        guard t.lists > 0 else { return "No lists" }
        let on = model.blocklists.filter(\.isEnabled).count
        return "\(on) of \(t.lists) \(t.lists == 1 ? "list" : "lists") on, \(Formatting.count(t.activeEntries)) active entries, \(Formatting.count(t.blockedToday)) blocked today"
    }


    private var visibleLists: [Blocklist] {
        let needle = model.searchText.trimmingCharacters(in: .whitespaces)
        let filtered = needle.isEmpty ? model.blocklists : model.blocklists.filter {
            $0.name.localizedCaseInsensitiveContains(needle) || $0.location.localizedCaseInsensitiveContains(needle)
                || $0.sourceTitle.localizedCaseInsensitiveContains(needle) || $0.summary.localizedCaseInsensitiveContains(needle)
        }
        return filtered.sorted(using: sortOrder)
    }

    private func show(_ id: UUID) {
        model.selectedBlocklistID = id
        showsInspector = true
    }

    private func showDetails(_ id: UUID) {
        show(id)
        entriesOf = id
    }


    private func table(_ lists: [Blocklist], selection: Binding<UUID?>) -> some View {
        Table(lists, selection: selection, sortOrder: $sortOrder) {
            TableColumn("On") { list in
                Toggle("Enable \(list.name)", isOn: model.blocklistEnabledBinding(list.id))
                    .labelsHidden().toggleStyle(.checkbox)
            }
            .width(44)

            TableColumn("List", value: \Blocklist.name) { list in
                VStack(alignment: .leading, spacing: 1) {
                    Text(list.name).fontWeight(.medium).lineLimit(1)
                    Text(list.sourceDescription).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                }
                .dimmed(list.status == .off)
            }
            .width(min: 150, ideal: 260)

            TableColumn("Contains") { list in
                Text(BlocklistKindsCache.kinds(for: list)).dimmed(list.status == .off)
            }
            .width(min: 70, ideal: 110)

            TableColumn("Source", value: \Blocklist.sourceTitle) { list in
                Label(list.sourceTitle, systemImage: list.sourceSymbol).dimmed(list.status == .off)
            }
            .width(min: 76, ideal: 100)

            TableColumn("Entries", value: \Blocklist.entryCount) { list in
                Text(Formatting.count(list.entryCount)).tabularNumbers().dimmed(list.status == .off)
            }
            .width(min: 56, ideal: 80)
            .alignment(.numeric)

            TableColumn("Updated", value: \Blocklist.updatedAt) { list in
                Text(list.updatedText).tabularNumbers().lineLimit(1).dimmed(list.status == .off)
            }
            .width(min: 76, ideal: 130)

            TableColumn("Blocked", value: \Blocklist.blockedToday) { list in
                Text(list.status == .off ? "Off" : Formatting.count(list.blockedToday)).tabularNumbers().dimmed(list.status == .off)
                    .help(list.isReportOnly ? "Connections this list would have blocked today. Report only: they were allowed." : "")
            }
            .width(min: 56, ideal: 70)
            .alignment(.numeric)

            TableColumn("Status", value: \Blocklist.statusTitle) { list in
                if model.stagedBlocklistUpdates[list.id] != nil {
                    TagLabel("Update waiting", tone: .warning)
                } else {
                    TagLabel(list.statusTitle, tone: list.statusTone)
                }
            }
            .width(min: 76, ideal: 100)
        }
        .contextMenu(forSelectionType: UUID.self) { ids in
            contextMenu(for: ids)
        } primaryAction: { ids in
            if let id = ids.first { showDetails(id) }
        }
        .onDeleteCommand { if let list = model.blocklists.first(where: { $0.id == model.selectedBlocklistID }), !list.isBuiltIn { removalTarget = list.id } }
        .overlay {
            if lists.isEmpty { ContentUnavailableView.search(text: model.searchText) }
        }
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
    }

    @ViewBuilder private func contextMenu(for ids: Set<UUID>) -> some View {
        if let id = ids.first, let list = model.blocklists.first(where: { $0.id == id }) {
            Button(list.isEnabled ? "Disable" : "Enable") { model.toggleBlocklist(id) }
            if !list.isReportOnly {
                Button("Report Only") { model.setBlocklistStatus(id, .reportOnly, by: .window) }
            }
            Button("Show Details") { showDetails(id) }
            if model.stagedBlocklistUpdates[id] != nil {
                Button("Review Update…") { model.reviewedBlocklistID = id }
            }
            Button("Where Used…") { whereUsed = WhereUsedItem(title: list.name, target: .blocklist(id)) }
            if list.importedFileURL != nil {
                Button("Reveal Source File in Finder") { BlocklistFiles.reveal(list, model: model) }
            }
            if list.remoteURL != nil {
                Button("Update Now") { model.refreshBlocklistReportingErrors(id) }
                    .disabled(model.refreshingBlocklistIDs.contains(id))
            }
            if !list.isBuiltIn {
                Divider()
                Button("Remove List…", role: .destructive) { removalTarget = id }
            }
        }
    }


    private var emptyState: some View {
        ContentUnavailableView {
            Label("No Blocklists", systemImage: "shield.lefthalf.filled")
        } description: {
            Text("Subscribe to a list on the web, import a text file with one domain, address or range per line, or drop a file here.")
        } actions: {
            Button("Subscribe to List…") { chooseSubscription() }
                .buttonStyle(.borderedProminent).controlSize(.large)
            Button("Import List…") { chooseAndImport() }
                .controlSize(.large)
            if !model.hasTrackerList && !model.trackerCatalog.isEmpty {
                Button("Add Known Trackers") { model.setTrackerListEnabled(true); show(TrackerCatalog.listID) }
                    .controlSize(.large)
            }
        }
    }

    @ViewBuilder private var dropHighlight: some View {
        if isDropTargeted {
            RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous)
                .strokeBorder(Theme.accent, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
                .background(Theme.accent.opacity(0.06), in: RoundedRectangle(cornerRadius: Theme.Radius.card, style: .continuous))
                .padding(Theme.Spacing.s)
                .overlay { Label("Drop to Import", systemImage: "square.and.arrow.down").font(.title3.weight(.semibold)).foregroundStyle(Theme.accent) }
                .allowsHitTesting(false)
        }
    }


    private func chooseSubscription() {
        model.blocklistSubscribeRequested = true
    }

    private func chooseAndImport() {
        importFiles(BlocklistFiles.chooseFiles())
    }

    private func importFiles(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        importsInFlight += 1
        Task {
            defer { importsInFlight -= 1 }
            for url in urls {
                guard url.isFileURL else {
                    model.lastError = ModelError(title: "Couldn’t import “\(url.absoluteString)”",
                                                 message: "Only files on this Mac can be imported.")
                    continue
                }
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do {
                    let list = try await model.importBlocklist(url: url)
                    show(list.id)
                } catch {
                    model.lastError = ModelError(title: "Couldn’t import “\(url.lastPathComponent)”", message: error.localizedDescription)
                }
            }
        }
    }


    private var removalTitle: String {
        removalTarget.flatMap { id in model.blocklists.first { $0.id == id } }.map { "Remove “\($0.name)”?" } ?? "Remove list?"
    }

    private func removalMessage(_ id: UUID) -> String {
        guard let list = model.blocklists.first(where: { $0.id == id }) else { return "" }
        var text = "Its \(Formatting.count(list.entryCount)) entries stop blocking and the list is removed from all profiles."
        if list.remoteURL != nil { text += " eNGF stops downloading it." } else { text += " Your original file isn’t touched." }
        let exceptions = model.exceptions(for: list).count
        if exceptions > 0 { text += " \(exceptions) exception \(exceptions == 1 ? "rule stays" : "rules stay") in Rules." }
        return text
    }
}

private extension View {
    func dimmed(_ off: Bool) -> some View { foregroundStyle(off ? AnyShapeStyle(.secondary) : AnyShapeStyle(.primary)) }
}

#Preview("Blocklists") { BlocklistsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
