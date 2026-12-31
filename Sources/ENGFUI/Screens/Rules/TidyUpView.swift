import SwiftUI
import ENGFCore

public struct TidyUpView: View {
    @Environment(AppModel.self) private var model
    @State private var selection: Set<UUID> = []
    @State private var pendingDelete: [UUID] = []
    @State private var pendingMerge: [RuleFolding.Fold]?

    public init() {}

    init(selecting ids: Set<UUID>, merging folds: [RuleFolding.Fold]? = nil) {
        _selection = State(initialValue: ids)
        _pendingMerge = State(initialValue: folds)
    }

    private static let kinds: [RuleSuggestionKind] = [.programChanged, .noIdentityCheck, .unreachable, .redundant, .appMissing, .unused, .idlePriority]

    private var findings: [RuleSuggestion] { model.ruleSuggestions }

    public var body: some View { content.hiddenWhileLocked() }

    @ViewBuilder private var content: some View {
        let all = findings
        NavigationSplitView {
            list(all).navigationSplitViewColumnWidth(min: 300, ideal: 360, max: 520)
        } detail: {
            detail(all).fixedColumnMinimum()
        }
        .navigationTitle(tr("Tidy Up"))
        .navigationSubtitle(tr("\(all.count) rules to review"))
        .toolbar {
            ToolbarItem {
                Picker(tr("Unused After"), selection: Binding(get: { model.settings.unusedRuleDays },
                                                          set: { days in model.updateSettings(by: .user) { $0.unusedRuleDays = days } })) {
                    ForEach([30, 90, 180, 365], id: \.self) { Text(tr("Unused \($0) days")).tag($0) }
                }
                .help(tr("How long a rule may go without a match before it is listed"))
            }
            ToolbarItem {
                Button(tr("Merge…"), systemImage: "arrow.triangle.merge") { pendingMerge = model.mergeableRules() }
                    .help(tr("Make one rule with a list of servers of the rules that differ only in their server"))
            }
            ToolbarItemGroup {
                Button(tr("Update"), systemImage: "arrow.triangle.2.circlepath") { updateChanged(selection, in: all) }
                    .disabled(changedPrograms(selection, in: all).isEmpty)
                    .help(tr("Pin the selected rules for changed programs to the program now on disk"))
                Button(tr("Turn Off"), systemImage: "pause.circle") { turnOff(selection) }
                    .disabled(!selection.contains { model.rule(id: $0)?.isEnabled == true })
                    .help(tr("Disable the selected rules without deleting them"))
                Button(tr("Delete…"), systemImage: "trash") { pendingDelete = Array(selection) }
                    .disabled(selection.isEmpty)
                    .help(tr("Delete the selected rules"))
            }
        }
        .onAppear { if selection.isEmpty, let first = all.first { selection = [first.ruleID] } }
        .onChange(of: all.map(\.ruleID)) { _, ids in
            selection = selection.intersection(ids)
            if selection.isEmpty, let first = ids.first { selection = [first] }
        }
        .confirmationDialog(pendingDelete.count == 1 ? tr("Delete this rule?") : tr("Delete \(pendingDelete.count) rules?"),
                            isPresented: Binding(get: { !pendingDelete.isEmpty }, set: { if !$0 { pendingDelete = [] } }),
                            titleVisibility: .visible) {
            Button(pendingDelete.count == 1 ? tr("Delete Rule") : tr("Delete Rules"), role: .destructive) {
                model.deleteRules(Array(pendingDelete))
                pendingDelete = []
            }
            Button(tr("Cancel"), role: .cancel) {}
        } message: { Text(tr("This can’t be undone.")) }
        .confirmationDialog(mergeTitle, isPresented: Binding(get: { pendingMerge != nil }, set: { if !$0 { pendingMerge = nil } }),
                            titleVisibility: .visible) {
            if pendingMerge?.isEmpty == false {
                Button(tr("Merge Rules")) {
                    model.mergeRules()
                    pendingMerge = nil
                }
                Button(tr("Cancel"), role: .cancel) {}
            } else {
                Button(tr("OK"), role: .cancel) {}
            }
        } message: {
            if pendingMerge?.isEmpty == false { Text(tr("Every connection is decided as before. Undo in Rules takes it back. Other Macs keep their rules until you merge there.")) }
        }
    }

    private var mergeTitle: String {
        guard let folds = pendingMerge, !folds.isEmpty else { return tr("No rules to merge") }
        let gone = folds.reduce(0) { $0 + $1.others.count }
        return tr("Merge \(gone + folds.count) rules into \(folds.count)?")
    }

    private func changedPrograms(_ ids: Set<UUID>, in all: [RuleSuggestion]) -> [UUID] {
        all.filter { $0.kind == .programChanged && ids.contains($0.ruleID) }.map(\.ruleID)
    }

    private func updateChanged(_ ids: Set<UUID>, in all: [RuleSuggestion]) {
        model.repinRulesToProgramOnDisk(changedPrograms(ids, in: all))
    }

    private func turnOff(_ ids: Set<UUID>) {
        model.setRulesEnabled(Array(ids), false)
    }


    @ViewBuilder private func list(_ all: [RuleSuggestion]) -> some View {
        let byKind = Dictionary(grouping: all, by: \.kind)
        List(selection: $selection) {
            ForEach(Self.kinds, id: \.self) { kind in
                if let items = byKind[kind] {
                    Section(tr("\(sectionTitle(kind)) (\(items.count))")) {
                        ForEach(items, id: \.ruleID) { item in
                            if let rule = model.rule(id: item.ruleID) { row(rule).tag(item.ruleID) }
                        }
                    }
                }
            }
            if !model.endedRules.isEmpty {
                Section(tr("Ended temporary rules (\(model.endedRules.count))")) {
                    ForEach(model.endedRules) { rule in
                        HStack {
                            row(rule)
                            Spacer()
                            Menu(tr("Restore")) {
                                Button(tr("For 1 Hour")) { model.restoreEndedRule(rule.id, for: 3600) }
                                Button(tr("Permanently")) { model.restoreEndedRule(rule.id) }
                                Divider()
                                Button(tr("Forget")) { model.forgetEndedRule(rule.id) }
                            }
                            .fixedSize()
                        }
                        .selectionDisabled()
                    }
                }
            }
        }
    }

    private func row(_ rule: Rule) -> some View {
        Label {
            VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                Text(model.ruleTitle(rule)).lineLimit(2)
                Text(caption(rule))
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        } icon: {
            RuleActionIcon(action: rule.action)
        }
    }

    private func caption(_ rule: Rule) -> String {
        let port = rule.condition.port == .any ? tr("Any port") : tr("Port \(rule.condition.port.title)")
        return [port, rule.condition.direction.title, groupName(rule), rule.isEnabled ? nil : tr("off")].compactMap(\.self).joined(separator: ", ")
    }

    private func sectionTitle(_ kind: RuleSuggestionKind) -> String {
        switch kind {
        case .redundant: tr("Redundant")
        case .unreachable: tr("Never reached")
        case .appMissing: tr("App no longer installed")
        case .unused: tr("Unused for \(model.settings.unusedRuleDays) days")
        case .programChanged: tr("Program changed")
        case .noIdentityCheck: tr("No identity check")
        case .idlePriority: tr("Priority changes nothing")
        }
    }

    private func groupName(_ rule: Rule) -> String { model.groups.first { $0.id == rule.groupID }?.title ?? tr("No group") }


    @ViewBuilder private func detail(_ all: [RuleSuggestion]) -> some View {
        if all.isEmpty {
            ContentUnavailableView {
                Label(tr("Nothing to Tidy"), systemImage: "checkmark.seal")
            } description: {
                Text(tr("No redundant, unused or orphaned rules were found."))
            }
        } else if selection.count == 1, let id = selection.first, let finding = all.first(where: { $0.ruleID == id }),
                  let rule = model.rule(id: id) {
            findingForm(rule, finding: finding)
        } else {
            ContentUnavailableView(tr("\(selection.count) Rules Selected"), systemImage: "checklist")
        }
    }

    private func findingForm(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let cover = model.rule(id: finding.coveredBy)
        return Form {
            Section(tr("Finding")) {
                Text(reason(rule, finding: finding, cover: cover)).fixedSize(horizontal: false, vertical: true)
                LabeledContent(tr("Suggested step"), value: model.tidyStep(for: finding.kind).title)
                HStack {
                    Button(tr("Show in Rules")) { model.showInRules(rule.id) }
                    Spacer()
                    if finding.kind == .noIdentityCheck, model.canPin(rule) { Button(tr("Pin to This Program")) { model.repinRuleToProgramOnDisk(rule.id) } }
                    if finding.kind == .idlePriority {
                        Button(tr("Remove Priority")) { var changed = rule; changed.isPriority = false; model.updateRule(changed) }
                    }
                    if finding.kind == .programChanged { Button(tr("Update Rule")) { model.repinRuleToProgramOnDisk(rule.id) } }
                    if rule.isEnabled { Button(tr("Turn Off")) { model.setRuleEnabled(rule.id, false) } }
                    Button(tr("Delete…"), role: .destructive) { pendingDelete = [rule.id] }
                }
            }
            comparison(rule, cover: cover)
            applicationSection(rule)
            trafficSection(rule)
            adviceSection(rule)
            aiSection(rule, finding: finding)
        }
        .formStyle(.grouped)
        .textSelection(.enabled)
    }

    private func reason(_ rule: Rule, finding: RuleSuggestion, cover: Rule?) -> String {
        switch finding.kind {
        case .redundant:
            guard let cover else { return tr("Another rule already decides every connection this rule matches, the same way. Deleting this rule changes no decision.") }
            return tr("“\(model.ruleTitle(cover))” already decides every connection this rule matches, the same way. Deleting this rule changes no decision.")
        case .unreachable:
            if let cover {
                return tr("“\(model.ruleTitle(cover))” above matches every connection this rule would, so it never decides. Move this rule higher, or delete it.")
            }
            if let list = model.blocklists.first(where: { $0.id == finding.coveredBy }) {
                return tr("The blocklist “\(list.name)” above matches every connection this rule would, so it never decides. Move this rule higher, or delete it.")
            }
            return tr("Something above matches every connection this rule would, so it never decides. Move this rule higher, or delete it.")
        case .appMissing:
            return tr("The application can’t be found on this Mac, so this rule can’t match anything.")
        case .unused:
            return rule.lastMatchedAt.map { tr("No connection has matched since \(Formatting.shortDate($0)).") } ?? tr("No connection has matched since it was made.")
        case .programChanged:
            return tr("The program at this path is different code than when the rule was made, so the rule does not apply to it.")
        case .noIdentityCheck:
            return tr("This rule allows whatever program is at its path. No signature and no code hash is checked, so a replaced file is allowed too.")
        case .idlePriority:
            return tr("No rule or blocklist that this one beats only by priority can apply to the same connections.")
        }
    }

    private func comparison(_ rule: Rule, cover: Rule?) -> some View {
        Section(cover == nil ? tr("Rule") : tr("Rule and the rule covering it")) {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.s) {
                if cover != nil {
                    GridRow {
                        Text(verbatim: "")
                        Text(tr("This rule")).font(.headline)
                        Text(tr("Covered by")).font(.headline)
                    }
                }
                ForEach(fields(rule).indices, id: \.self) { i in
                    let mine = fields(rule)[i]
                    let theirs = cover.map { fields($0)[i].value }
                    GridRow {
                        Text(mine.label).foregroundStyle(.secondary).gridColumnAlignment(.leading)
                        Text(mine.value).fontWeight(theirs != nil && theirs != mine.value ? .semibold : .regular)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        if let theirs {
                            Text(theirs).fontWeight(theirs != mine.value ? .semibold : .regular)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
            }
            .padding(.vertical, Theme.Spacing.xs)
        }
    }

    private func fields(_ rule: Rule) -> [(label: String, value: String)] {
        let condition = rule.condition
        return [
            (tr("Action"), rule.isPriority ? tr("\(rule.action.title) (priority)") : rule.action.title),
            (tr("Application"), RuleText.appName(condition.app, appGroups: model.appGroups)),
            (tr("Server"), shown(condition.server.phrase)),
            (tr("Port"), condition.port.title),
            (tr("Protocol"), condition.transport.title),
            (tr("Direction"), condition.direction.title),
            (tr("Network"), condition.interface.title),
            (tr("Countries"), condition.geo.phrase.map(shown) ?? tr("Any")),
            (tr("Group"), groupName(rule)),
            (tr("State"), rule.isEnabled ? tr("On") : tr("Off##rule")),
            (tr("Duration"), rule.lifetime.title),
            (tr("Created"), Formatting.shortDate(rule.createdAt)),
            (tr("Matches"), Formatting.count(rule.matchCount)),
            (tr("Last match"), rule.lastMatchedAt.map { Formatting.shortDate($0) } ?? tr("Never")),
        ]
    }

    @ViewBuilder private func applicationSection(_ rule: Rule) -> some View {
        if case .app(let ref) = rule.condition.app {
            Section(tr("Application")) {
                LabeledContent(tr("Installed##program"), value: model.isInstalled(ref) ? tr("Yes") : tr("No"))
                if let id = ref.bundleID { LabeledContent(tr("Bundle identifier"), value: id) }
                if let team = ref.teamID { LabeledContent(tr("Team"), value: team) }
                if let path = ref.path { LabeledContent(tr("Path")) { Text(path).lineLimit(3).truncationMode(.middle) } }
                LabeledContent(tr("Identified by"), value: ref.identifyBy == .signature ? tr("Code signature") : tr("Path"))
                if !rule.notes.isEmpty { LabeledContent(tr("Notes"), value: shown(rule.notes)) }
            }
        }
    }

    @ViewBuilder private func trafficSection(_ rule: Rule) -> some View {
        let connections = model.connectionsDecided(by: rule.id)
        Section(tr("Recorded connections (\(connections.count))")) {
            if connections.isEmpty {
                Text(tr("None in the recorded history")).foregroundStyle(.secondary)
            } else {
                ForEach(connections.prefix(AppModel.tidyDestinationLimit), id: \.id) { c in
                    LabeledContent(tr("\(c.endpoint.displayHost), port \(String(c.endpoint.port))")) {
                        Text(tr("\(c.app.name), \(Formatting.shortDate(c.lastSeen))"))
                    }
                }
            }
        }
    }

    private func adviceSection(_ rule: Rule) -> some View {
        let advice = model.tidyAdvice(for: rule)
        return Section(tr("On this Mac, from your other rules")) {
            LabeledContent(tr("Suggestion")) {
                if let action = advice.recommendation {
                    Text(tr("\(action.title) (\(Int((advice.confidence * 100).rounded()))% confidence)"))
                        .foregroundStyle(action == rule.action ? Theme.allowed : Theme.attention)
                } else {
                    Text(tr("Not enough to suggest")).foregroundStyle(.secondary)
                }
            }
            ForEach(advice.reasons, id: \.self) { Text(shown($0)).foregroundStyle(.secondary) }
        }
    }

    private func aiSection(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let id = model.tidyAIID(for: rule)
        return Section(tr("AI explanation")) {
            if let text = model.aiExplanation(for: id) {
                Text(text).fixedSize(horizontal: false, vertical: true)
            }
            if let recommendation = model.aiRecommendation(for: id), !model.aiBusy(for: id) {
                LabeledContent(tr("AI suggests")) {
                    HStack(spacing: Theme.Spacing.m) {
                        Text(recommendation.label).fontWeight(.semibold)
                        if recommendation == .disable, rule.isEnabled { Button(tr("Turn Off")) { model.setRuleEnabled(rule.id, false) } }
                        if recommendation == .delete { Button(tr("Delete…"), role: .destructive) { pendingDelete = [rule.id] } }
                    }
                }
            }
            if model.aiBusy(for: id) {
                ProgressView().controlSize(.small)
            } else if model.aiConfigured {
                Button(model.aiExplanation(for: id) == nil ? tr("Explain") : tr("Explain Again")) { model.askAIAbout(rule: rule, finding: finding) }
            } else {
                LabeledContent(tr("No model set up")) {
                    Button(tr("Open Settings")) { model.openSettingsWindow() }
                }
            }
        }
    }
}
