import SwiftUI
import ENGFCore

struct BlocklistInspector: View {
    @Environment(AppModel.self) private var model
    let listID: UUID?
    var onRemove: (UUID) -> Void

    @State private var showsEntries = false

    private static let previewCount = 8

    var body: some View {
        _ = model.statisticsRevision
        return Group {
            if let id = listID, let list = model.blocklists.first(where: { $0.id == id }) {
                details(list)
            } else {
                ContentUnavailableView("No List Selected", systemImage: "shield.lefthalf.filled",
                                       description: Text("Select a blocklist to see its details."))
            }
        }
    }

    private var defaultDNSAnswer: BlocklistDNSAnswer {
        IPAddress(model.settings.dnsSinkholeAddress.trimmingCharacters(in: .whitespaces)) == nil ? .nxdomain : .sinkhole
    }

    private func details(_ list: Blocklist) -> some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    HStack(alignment: .firstTextBaseline) {
                        Text(list.name).font(.title3.weight(.semibold)).textSelection(.enabled)
                        Spacer(minLength: Theme.Spacing.s)
                        TagLabel(list.statusTitle, tone: list.statusTone)
                    }
                    if !list.summary.isEmpty {
                        Text(list.summary).font(.callout).foregroundStyle(.secondary)
                    }
                }
                Picker("Status", selection: model.blocklistStatusBinding(list.id)) {
                    ForEach(BlocklistStatus.allCases, id: \.self) { status in
                        Text(status.title).tag(status)
                    }
                }
                .infoHelp("On blocks what the list holds. Report Only blocks nothing: a connection the list would have blocked is allowed and logged as one it would have blocked, so you can try a list before you use it. Off ignores the list.",
                          more: "On blocks what the list holds. Report Only blocks nothing: each connection the list would have blocked is allowed, and the log and the monitor show it as one the list would have blocked. Use it to try a feed before it blocks anything. Off ignores the list.")
                Picker("Blocks", selection: model.blocklistScopeBinding(list.id)) {
                    ForEach(BlocklistScope.allCases, id: \.self) { scope in
                        Text(scope.title).tag(scope)
                    }
                }
                Picker("DNS answer", selection: model.blocklistDNSAnswerBinding(list.id)) {
                    Text("Default (\(defaultDNSAnswer.title))").tag(BlocklistDNSAnswer?.none)
                    ForEach(BlocklistDNSAnswer.allCases, id: \.self) { answer in
                        Text(answer.title).tag(BlocklistDNSAnswer?.some(answer))
                    }
                }
                .disabled(!model.settings.dnsProtectionEnabled || !model.settings.dnsSinkholeBlocklists || list.isReportOnly)
                .infoHelp("How DNS Protection answers a name of this list, when it also answers blocklisted domains: the name does not exist, it has no address, the sinkhole address, or Report Only, which lets the name resolve and notes the list in the DNS log. Default gives the answer every blocked name gets.",
                          more: "When DNS Protection also answers blocklisted domains, this chooses its answer for the names of this list. Does Not Exist answers NXDOMAIN. No Address answers NOERROR without records. Sinkhole Address answers the sinkhole address set in DNS Protection, or NXDOMAIN while none is set. Report Only lets the name resolve and notes the list in the DNS log. Default gives the answer every blocked name gets. A list that is Report Only reports at DNS level too.")
                if list.scope == .browsersOnly {
                    Text("Only browser connections are blocked by this list; other apps keep reaching these servers.")
                        .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                }
            }

            Section("Details") {
                MachineScopeToggle(machineID: list.machineID) { model.setBlocklistMachine(list.id, $0) }
                LabeledContent("Source") { Label(list.sourceDescription, systemImage: list.sourceSymbol).labelStyle(.titleAndIcon) }
                LabeledContent("Location") { Text(list.location).font(.egMonoSmall).textSelection(.enabled).lineLimit(3).truncationMode(.middle) }
                LabeledContent("Contains", value: BlocklistKindsCache.kinds(for: list))
                LabeledContent("Entries", value: Formatting.count(list.entryCount)).tabularNumbers()
                LabeledContent(list.isReportOnly ? "Would have blocked today" : "Blocked today", value: Formatting.count(list.blockedToday)).tabularNumbers()
                LabeledContent(list.remoteURL == nil ? (list.isBuiltIn ? "Last updated" : "Last imported") : "Last changed") {
                    Text(list.updatedAt.formatted(date: .abbreviated, time: .shortened)).tabularNumbers()
                }
                if list.remoteURL != nil {
                    Picker("Update", selection: Binding(get: { list.chosenInterval }, set: { model.setBlocklistInterval(list.id, $0) })) {
                        Text("Automatic").tag(TimeInterval?.none)
                        Text("Hourly").tag(TimeInterval?.some(3_600))
                        Text("Every 6 hours").tag(TimeInterval?.some(21_600))
                        Text("Daily").tag(TimeInterval?.some(86_400))
                        Text("Weekly").tag(TimeInterval?.some(604_800))
                    }
                    LabeledContent("Last downloaded") {
                        Text(list.checkedAt.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? "Never").tabularNumbers()
                    }
                }
                if let skipped = list.skippedLines, skipped > 0 {
                    LabeledContent("Lines skipped", value: Formatting.count(skipped)).tabularNumbers()
                        .help("Lines that are not a domain, address or range. eNGF ignores them.")
                }
                LabeledContent("Used by", value: model.profileSummary(for: list))
            }

            if let error = list.lastError {
                Section("Last Download") {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(Theme.attention)
                    Text("eNGF keeps blocking with the entries it downloaded before, and tries again within the hour.")
                        .font(.callout).foregroundStyle(.secondary)
                }
            }

            entriesSection(list)
            exceptionsSection(list)

            Section {
                if list.importedFileURL != nil {
                    Button("Reveal Source File in Finder", systemImage: "folder") { BlocklistFiles.reveal(list, model: model) }
                }
                if list.remoteURL != nil {
                    let busy = model.refreshingBlocklistIDs.contains(list.id)
                    Button(busy ? "Updating…" : "Update Now", systemImage: "arrow.clockwise") { model.refreshBlocklistReportingErrors(list.id) }
                        .disabled(busy)
                }
                Button("Export Entries…", systemImage: "square.and.arrow.up") { BlocklistFiles.exportEntries(of: list, model: model) }
                    .disabled(list.entries.isEmpty)
                if !list.isBuiltIn {
                    Button("Remove List…", systemImage: "trash", role: .destructive) { onRemove(list.id) }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showsEntries) { BlocklistEntriesSheet(listID: list.id) }
    }

    @ViewBuilder private func entriesSection(_ list: Blocklist) -> some View {
        Section {
            if list.entries.isEmpty {
                Text("This list has no entries.").foregroundStyle(.secondary)
            } else {
                ForEach(Array(list.entries.prefix(Self.previewCount)), id: \.value) { entry in
                    HStack {
                        Text(entry.value).font(.egMonoSmall).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                        Spacer(minLength: Theme.Spacing.s)
                        TagLabel(entry.kind.title)
                    }
                }
                if list.entries.count > Self.previewCount {
                    Button("Browse All Entries…") { showsEntries = true }
                }
            }
        } header: {
            HStack {
                Text("Entries")
                Spacer()
                if !list.entries.isEmpty {
                    Text("showing \(Formatting.count(min(Self.previewCount, list.entries.count))) of \(Formatting.count(list.entries.count))")
                        .font(.caption).tabularNumbers()
                }
            }
        }
    }

    @ViewBuilder private func exceptionsSection(_ list: Blocklist) -> some View {
        let rules = model.exceptions(for: list)
        Section("Exceptions") {
            if rules.isEmpty {
                Text("No exceptions. To allow one address this list blocks, check it above and choose Allow Exception.")
                    .font(.callout).foregroundStyle(.secondary)
            } else {
                ForEach(rules) { rule in
                    HStack {
                        RuleBadge(action: rule.action)
                        Text(model.ruleTitle(rule)).lineLimit(2)
                            .foregroundStyle(rule.isEnabled ? .primary : .secondary)
                        Spacer(minLength: Theme.Spacing.s)
                        Button { model.selectedRuleID = rule.id; model.navigate(to: .rules) } label: {
                            Image(systemName: "arrow.right.circle")
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel("Show rule in Rules")
                        .help("Show this rule in Rules")
                    }
                }
            }
        }
    }
}

struct BlocklistEntriesSheet: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    let listID: UUID
    @State private var filter = ""

    private static let limit = 500

    var body: some View {
        let list = model.blocklists.first { $0.id == listID }
        let needle = filter.trimmingCharacters(in: .whitespaces).lowercased()
        let entries = list?.entries ?? []
        let shown = Array(entries.lazy.filter { needle.isEmpty || $0.value.contains(needle) }.prefix(Self.limit))

        VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 0) {
                    Text(list?.name ?? "Entries").font(.headline)
                    Text(needle.isEmpty
                         ? "Showing \(Formatting.count(shown.count)) of \(Formatting.count(entries.count)) entries"
                         : "Showing \(Formatting.count(shown.count)) matching entries" + (shown.count == Self.limit ? " (first \(Self.limit))" : ""))
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers()
                }
                Spacer()
                TextField("Filter entries", text: $filter)
                    .textFieldStyle(.roundedBorder).frame(width: 220)
                    .accessibilityLabel("Filter entries")
            }
            .padding(Theme.Spacing.l)
            Divider()
            List(shown, id: \.value) { entry in
                HStack {
                    Text(entry.value).font(.egMonoSmall).textSelection(.enabled)
                    Spacer()
                    TagLabel(entry.kind.title)
                }
            }
            .overlay { if shown.isEmpty { ContentUnavailableView.search(text: filter) } }
            Divider()
            HStack { Spacer(); Button("Done") { dismiss() }.keyboardShortcut(.defaultAction) }
                .padding(Theme.Spacing.m)
        }
        .frame(width: 520, height: 520)
    }
}

#Preview("Inspector, nothing selected") {
    BlocklistInspector(listID: nil, onRemove: { _ in }).environment(AppModel.preview).frame(width: 340, height: 500)
}
