import SwiftUI
import UniformTypeIdentifiers
import ENGFCore

struct BlocklistsScreen: View {
    @Environment(AppModel.self) private var model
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
        return filtered.sorted { $0.sortOrder < $1.sortOrder }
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
        ListTable(lists, name: "blocklists", label: "Blocklists", columns: columns, fill: "list", selection: selection.asSet(), rowHeight: 38,
                  delete: { if let list = model.blocklists.first(where: { $0.id == model.selectedBlocklistID }), !list.isBuiltIn { removalTarget = list.id } },
                  perform: { _, list in model.toggleBlocklist(list.id) }, open: { showDetails($0.id) }, menu: contextMenu)
        .overlay {
            if lists.isEmpty { ContentUnavailableView.search(text: model.searchText) }
        }
        .clipShape(RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
        .sheet(item: $whereUsed) { WhereUsedSheet(title: $0.title, target: $0.target) }
    }

    private var columns: [OutlineColumn<Blocklist>] {
        func ink(_ list: Blocklist) -> NSColor { list.status == .off ? .secondaryLabelColor : .labelColor }
        return [
            OutlineColumn(id: "on", title: "On", ideal: 44, order: nil) { .checkbox($0.isEnabled, .init(id: "on", label: "Enable \($0.name)")) },
            OutlineColumn(id: "list", title: "List", ideal: 260, min: 150, order: KeyPathComparator(\.name)) {
                CellContent(parts: [.lines([.init(text: $0.name, color: ink($0), isTitle: true), .init(text: $0.sourceDescription)])], help: "\($0.name)\n\($0.sourceDescription)")
            },
            OutlineColumn(id: "contains", title: "Contains", ideal: 110, min: 70, order: nil) { .text(BlocklistKindsCache.kinds(for: $0), color: ink($0)) },
            OutlineColumn(id: "source", title: "Source", ideal: 110, min: 76, order: KeyPathComparator(\.sourceTitle)) {
                CellContent(parts: [.symbol($0.sourceSymbol, color: ink($0)), .text($0.sourceTitle, color: ink($0))])
            },
            OutlineColumn(id: "entries", title: "Entries", ideal: 80, min: 56, isTrailing: true, order: KeyPathComparator(\.entryCount)) { .number(Formatting.count($0.entryCount), color: ink($0)) },
            OutlineColumn(id: "updated", title: "Updated", ideal: 130, min: 76, order: KeyPathComparator(\.updatedAt)) { .text($0.updatedText, color: ink($0)) },
            OutlineColumn(id: "blocked", title: "Blocked", ideal: 70, min: 56, isTrailing: true, order: KeyPathComparator(\.blockedToday)) {
                .number($0.status == .off ? "Off" : Formatting.count($0.blockedToday), color: ink($0),
                        help: $0.isReportOnly ? "Connections this list would have blocked today. Report only: they were allowed." : nil)
            },
            OutlineColumn(id: "status", title: "Status", ideal: 110, min: 76, order: KeyPathComparator(\.statusTitle)) { list in
                let tag = model.stagedBlocklistUpdates[list.id] != nil ? TagLabel("Update waiting", tone: .warning) : TagLabel(list.statusTitle, tone: list.statusTone)
                return CellContent(parts: [.tag(tag.text, color: NSColor(tag.color))])
            },
        ]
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

#Preview("Blocklists") { BlocklistsScreen().environment(AppModel.preview).frame(width: 1000, height: 700) }
