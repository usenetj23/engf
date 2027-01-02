import ENGFCore
import SwiftUI

struct BlocklistInspector: View {
    @Environment(AppModel.self) private var model
    let listID: UUID?
    var onRemove: (UUID) -> Void

    @State private var isBrowsingEntries = false
    @State private var isShowingMatches = false

    var body: some View {
        let _ = model.statisticsRevision
        if let list = model.blocklists.first(where: { $0.id == listID }) {
            Form {
                BlocklistBehaviourSection(list: list)
                BlocklistDetailsSection(list: list)
                if list.updateProblem != nil { BlocklistFailureSection(list: list) }
                BlocklistEntriesPreview(list: list) { isBrowsingEntries = true }
                BlocklistExceptionsSection(list: list)
                Section {
                    Button(tr("Show Recorded Matches…"), systemImage: "clock.arrow.circlepath") { isShowingMatches = true }
                        .disabled(list.entries.isEmpty)
                    ForEach(BlocklistCommand.allCases.filter { $0.isOffered(by: list) }, id: \.self) {
                        BlocklistCommandButton(command: $0, list: list, onRemove: onRemove)
                    }
                }
            }
            .formStyle(.grouped)
            .sheet(isPresented: $isBrowsingEntries) { BlocklistEntriesSheet(listID: list.id) }
            .sheet(isPresented: $isShowingMatches) { BlocklistMatchesSheet(list: list) }
        } else {
            ContentUnavailableView(tr("No List Selected"), systemImage: "shield.lefthalf.filled",
                                   description: Text(tr("Select a blocklist to see its details.")))
        }
    }
}

private struct BlocklistBehaviourSection: View {
    @Environment(AppModel.self) private var model
    let list: Blocklist

    private var defaultAnswer: BlocklistDNSAnswer {
        let sinkhole = model.settings.dnsSinkholeAddress.trimmingCharacters(in: .whitespaces)
        return IPAddress(sinkhole) != nil ? .sinkhole : .nxdomain
    }

    private var answersDNS: Bool {
        model.settings.dnsProtectionEnabled && model.settings.dnsSinkholeBlocklists && !list.isReportOnly
    }

    var body: some View {
        Section {
            heading
            Picker(tr("Status"), selection: model.blocklistStatusBinding(list.id)) {
                ForEach(BlocklistStatus.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("On blocks what the list holds. Report Only blocks nothing: a connection the list would have blocked is allowed and logged as one it would have blocked, so you can try a list before you use it. Off ignores the list."),
                      more: tr("On blocks what the list holds. Report Only blocks nothing: each connection the list would have blocked is allowed, and the log and the monitor show it as one the list would have blocked. Use it to try a feed before it blocks anything. Off ignores the list."))
            Picker(tr("Blocks"), selection: model.blocklistScopeBinding(list.id)) {
                ForEach(BlocklistScope.allCases, id: \.self) { Text($0.title).tag($0) }
            }
            .infoHelp(tr("Every app blocks the list for all applications. Browsers only blocks it only for browser connections; other apps keep reaching these servers."),
                      more: tr("Every app blocks what the list holds for every application. Browsers only blocks it only for connections of browsers, and other apps keep reaching these servers. While settings are locked, a list can be set to Every app but not to Browsers only."))
            Picker(tr("DNS answer"), selection: model.blocklistDNSAnswerBinding(list.id)) {
                Text(tr("Default (\(defaultAnswer.title))")).tag(BlocklistDNSAnswer?.none)
                ForEach(BlocklistDNSAnswer.allCases, id: \.self) { Text($0.title).tag(BlocklistDNSAnswer?.some($0)) }
            }
            .disabled(!answersDNS)
            .infoHelp(tr("How DNS Protection answers a name of this list, when it also answers blocklisted domains: the name does not exist, it has no address, the sinkhole address, or Answer and Log, which lets the name resolve and notes the list in the DNS log. The list still blocks the connection. Default gives the answer every blocked name gets."),
                      more: tr("When DNS Protection also answers blocklisted domains, this chooses its answer for the names of this list. Does Not Exist answers NXDOMAIN. No Address answers NOERROR without records. Sinkhole Address answers the sinkhole address set in DNS Protection, or NXDOMAIN while none is set. Answer and Log lets the name resolve and notes the list in the DNS log; the list still blocks the connection itself. To let connections through and only log them, set Status to Report Only, which reports in the DNS log too. Default gives the answer every blocked name gets."))
        }
    }

    private var heading: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
            HStack(alignment: .firstTextBaseline) {
                Text(list.name).font(.title3.weight(.semibold)).textSelection(.enabled)
                Spacer(minLength: Theme.Spacing.s)
                TagLabel(list.statusTitle, tone: list.statusTone)
            }
            if !list.summary.isEmpty {
                BlocklistNote(ENGFCore.shown(list.summary))
            }
        }
    }
}

private struct BlocklistDetailsSection: View {
    @Environment(AppModel.self) private var model
    let list: Blocklist

    private static let intervals: [(title: String, seconds: TimeInterval?)] = [
        (tr("Automatic"), nil), (tr("Hourly"), 3_600), (tr("Every 6 hours"), 21_600), (tr("Daily"), 86_400), (tr("Weekly"), 604_800),
    ]

    private static func moment(_ date: Date) -> String { date.formatted(date: .abbreviated, time: .shortened) }

    private var figures: [(title: String, value: String)] {
        let changed = list.remoteURL != nil ? tr("Last changed") : list.isBuiltIn ? tr("Last updated") : tr("Last imported")
        return [
            (tr("Contains"), BlocklistKindsCache.kinds(for: list)),
            (tr("Entries"), Formatting.count(list.entryCount)),
            (list.isReportOnly ? tr("Would have blocked today") : tr("Blocked today"), Formatting.count(list.blockedToday)),
            (changed, Self.moment(list.updatedAt)),
        ]
    }

    var body: some View {
        Section(tr("Details")) {
            MachineScopeToggle(machineID: list.machineID) { model.setBlocklistMachine(list.id, $0, by: .window) }
            LabeledContent(tr("Source")) { Label(list.sourceDescription, systemImage: list.sourceSymbol).labelStyle(.titleAndIcon) }
            LabeledContent(tr("Location##list")) {
                Text(list.location).font(.egMonoSmall).textSelection(.enabled).lineLimit(3).truncationMode(.middle)
            }
            ForEach(figures, id: \.title) { LabeledContent($0.title, value: $0.value).tabularNumbers() }
            if list.remoteURL != nil {
                Picker(tr("Update##interval"), selection: Binding { list.chosenInterval } set: { model.setBlocklistInterval(list.id, $0) }) {
                    ForEach(Self.intervals, id: \.title) { Text($0.title).tag($0.seconds) }
                }
                LabeledContent(tr("Last downloaded"), value: list.checkedAt.map(Self.moment) ?? tr("Never")).tabularNumbers()
            }
            if let skipped = list.skippedLines, skipped > 0 {
                LabeledContent(tr("Lines skipped"), value: Formatting.count(skipped)).tabularNumbers()
                    .help(tr("Lines eNGF ignored: not a domain, address or range, or a range so broad it would cut off the network."))
            }
            LabeledContent(tr("Used by"), value: model.profileSummary(for: list))
        }
    }
}

private struct BlocklistFailureSection: View {
    @Environment(AppModel.self) private var model
    let list: Blocklist

    var body: some View {
        Section(tr("Last Download")) {
            if let failure = list.lastError {
                warning(failure)
                BlocklistNote(tr("eNGF keeps blocking with the entries it downloaded before, and tries again within the hour."))
            }
            if let reason = list.heldUpdateReason {
                warning(reason)
                if model.stagedBlocklistUpdates[list.id] != nil {
                    Button(tr("Review Update…")) { model.reviewedBlocklistID = list.id }
                }
            }
        }
    }

    private func warning(_ text: String) -> some View {
        Label(ENGFCore.shown(text), systemImage: "exclamationmark.triangle.fill").foregroundStyle(Theme.attention)
    }
}

private struct BlocklistEntriesPreview: View {
    let list: Blocklist
    var onBrowse: () -> Void

    private static let shown = 8

    var body: some View {
        let total = list.entries.count
        Section {
            if total == 0 {
                Text(tr("This list has no entries.")).foregroundStyle(.secondary)
            } else {
                ForEach(Array(list.entries.prefix(Self.shown)), id: \.value, content: line)
                if total > Self.shown { Button(tr("Browse All Entries…"), action: onBrowse) }
            }
        } header: {
            HStack {
                Text(tr("Entries"))
                Spacer()
                if total > 0 {
                    Text(tr("showing \(min(Self.shown, total)) of \(total)")).font(.caption).tabularNumbers()
                }
            }
        }
    }

    private func line(_ entry: BlocklistEntry) -> some View {
        HStack {
            Text(entry.value).font(.egMonoSmall).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
            Spacer(minLength: Theme.Spacing.s)
            TagLabel(entry.kind.title)
        }
    }
}

private struct BlocklistExceptionsSection: View {
    @Environment(AppModel.self) private var model
    let list: Blocklist

    var body: some View {
        let exceptions = model.exceptions(for: list)
        Section(tr("Exceptions")) {
            if exceptions.isEmpty {
                BlocklistNote(tr("No exceptions. To allow one address this list blocks, check it above and choose Allow Exception."))
            }
            ForEach(exceptions, content: row)
        }
    }

    private func row(_ rule: Rule) -> some View {
        HStack {
            RuleBadge(action: rule.action)
            Text(model.ruleTitle(rule)).lineLimit(2).foregroundStyle(rule.isEnabled ? .primary : .secondary)
            Spacer(minLength: Theme.Spacing.s)
            Button {
                model.selectedRuleID = rule.id
                model.navigate(to: .rules)
            } label: {
                Image(systemName: "arrow.right.circle")
            }
            .buttonStyle(.borderless)
            .accessibilityLabel(tr("Show rule in Rules"))
            .help(tr("Show this rule in Rules"))
        }
    }
}

private struct BlocklistNote: View {
    let text: String

    init(_ text: String) { self.text = text }

    var body: some View { Text(text).font(.callout).foregroundStyle(.secondary) }
}

#Preview("Inspector, nothing selected") {
    BlocklistInspector(listID: nil, onRemove: { _ in }).environment(AppModel.preview).frame(width: 340, height: 500)
}
