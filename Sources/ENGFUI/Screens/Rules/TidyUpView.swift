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
        .navigationTitle("Tidy Up")
        .navigationSubtitle(all.count == 1 ? "1 rule to review" : "\(all.count) rules to review")
        .toolbar {
            ToolbarItem {
                Picker("Unused After", selection: Binding(get: { model.settings.unusedRuleDays },
                                                          set: { days in model.updateSettings(by: .user) { $0.unusedRuleDays = days } })) {
                    ForEach([30, 90, 180, 365], id: \.self) { Text("Unused \($0) days").tag($0) }
                }
                .help("How long a rule may go without a match before it is listed")
            }
            ToolbarItem {
                Button("Merge…", systemImage: "arrow.triangle.merge") { pendingMerge = model.mergeableRules() }
                    .help("Make one rule with a list of servers of the rules that differ only in their server")
            }
            ToolbarItemGroup {
                Button("Update", systemImage: "arrow.triangle.2.circlepath") { updateChanged(selection, in: all) }
                    .disabled(changedPrograms(selection, in: all).isEmpty)
                    .help("Pin the selected rules for changed programs to the program now on disk")
                Button("Turn Off", systemImage: "pause.circle") { turnOff(selection) }
                    .disabled(!selection.contains { model.rule(id: $0)?.isEnabled == true })
                    .help("Disable the selected rules without deleting them")
                Button("Delete…", systemImage: "trash") { pendingDelete = Array(selection) }
                    .disabled(selection.isEmpty)
                    .help("Delete the selected rules")
            }
        }
        .onAppear { if selection.isEmpty, let first = all.first { selection = [first.ruleID] } }
        .onChange(of: all.map(\.ruleID)) { _, ids in
            selection = selection.intersection(ids)
            if selection.isEmpty, let first = ids.first { selection = [first] }
        }
        .confirmationDialog(pendingDelete.count == 1 ? "Delete this rule?" : "Delete \(pendingDelete.count) rules?",
                            isPresented: Binding(get: { !pendingDelete.isEmpty }, set: { if !$0 { pendingDelete = [] } }),
                            titleVisibility: .visible) {
            Button(pendingDelete.count == 1 ? "Delete Rule" : "Delete Rules", role: .destructive) {
                model.deleteRules(Array(pendingDelete))
                pendingDelete = []
            }
            Button("Cancel", role: .cancel) {}
        } message: { Text("This can’t be undone.") }
        .confirmationDialog(mergeTitle, isPresented: Binding(get: { pendingMerge != nil }, set: { if !$0 { pendingMerge = nil } }),
                            titleVisibility: .visible) {
            if pendingMerge?.isEmpty == false {
                Button("Merge Rules") {
                    model.mergeRules()
                    pendingMerge = nil
                }
                Button("Cancel", role: .cancel) {}
            } else {
                Button("OK", role: .cancel) {}
            }
        } message: {
            if pendingMerge?.isEmpty == false { Text("Every connection is decided as before. Undo in Rules takes it back. Other Macs keep their rules until you merge there.") }
        }
    }

    private var mergeTitle: String {
        guard let folds = pendingMerge, !folds.isEmpty else { return "No rules to merge" }
        let gone = folds.reduce(0) { $0 + $1.others.count }
        return "Merge \(gone + folds.count) rules into \(folds.count)?"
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
                    Section("\(sectionTitle(kind)) (\(items.count))") {
                        ForEach(items, id: \.ruleID) { item in
                            if let rule = model.rule(id: item.ruleID) { row(rule).tag(item.ruleID) }
                        }
                    }
                }
            }
            if !model.endedRules.isEmpty {
                Section("Ended temporary rules (\(model.endedRules.count))") {
                    ForEach(model.endedRules) { rule in
                        HStack {
                            row(rule)
                            Spacer()
                            Menu("Restore") {
                                Button("For 1 Hour") { model.restoreEndedRule(rule.id, for: 3600) }
                                Button("Permanently") { model.restoreEndedRule(rule.id) }
                                Divider()
                                Button("Forget") { model.forgetEndedRule(rule.id) }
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
                Text("\(rule.condition.port == .any ? "Any port" : "Port \(rule.condition.port.title)"), \(rule.condition.direction.title), \(groupName(rule))\(rule.isEnabled ? "" : ", off")")
                    .font(.caption).foregroundStyle(.secondary).lineLimit(1)
            }
        } icon: {
            RuleActionIcon(action: rule.action)
        }
    }

    private func sectionTitle(_ kind: RuleSuggestionKind) -> String {
        switch kind {
        case .redundant: "Redundant"
        case .unreachable: "Never reached"
        case .appMissing: "App no longer installed"
        case .unused: "Unused for \(model.settings.unusedRuleDays) days"
        case .programChanged: "Program changed"
        case .noIdentityCheck: "No identity check"
        case .idlePriority: "Priority changes nothing"
        }
    }

    private func groupName(_ rule: Rule) -> String { model.groups.first { $0.id == rule.groupID }?.name ?? "No group" }


    @ViewBuilder private func detail(_ all: [RuleSuggestion]) -> some View {
        if all.isEmpty {
            ContentUnavailableView {
                Label("Nothing to Tidy", systemImage: "checkmark.seal")
            } description: {
                Text("No redundant, unused or orphaned rules were found.")
            }
        } else if selection.count == 1, let id = selection.first, let finding = all.first(where: { $0.ruleID == id }),
                  let rule = model.rule(id: id) {
            findingForm(rule, finding: finding)
        } else {
            ContentUnavailableView("\(selection.count) Rules Selected", systemImage: "checklist")
        }
    }

    private func findingForm(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let cover = model.rule(id: finding.coveredBy)
        return Form {
            Section("Finding") {
                Text(reason(rule, finding: finding, cover: cover)).fixedSize(horizontal: false, vertical: true)
                LabeledContent("Suggested step", value: model.tidyStep(for: finding.kind).title)
                HStack {
                    Button("Show in Rules") { model.showInRules(rule.id) }
                    Spacer()
                    if finding.kind == .noIdentityCheck, model.canPin(rule) { Button("Pin to This Program") { model.repinRuleToProgramOnDisk(rule.id) } }
                    if finding.kind == .idlePriority {
                        Button("Remove Priority") { var changed = rule; changed.isPriority = false; model.updateRule(changed) }
                    }
                    if finding.kind == .programChanged { Button("Update Rule") { model.repinRuleToProgramOnDisk(rule.id) } }
                    if rule.isEnabled { Button("Turn Off") { model.setRuleEnabled(rule.id, false) } }
                    Button("Delete…", role: .destructive) { pendingDelete = [rule.id] }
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
            let name = cover.map { "“\(model.ruleTitle($0))”" } ?? "another rule"
            return "\(name) already decides every connection this rule matches, the same way. Deleting this rule changes no decision."
        case .unreachable:
            let name = cover.map { "“\(model.ruleTitle($0))”" }
                ?? model.blocklists.first { $0.id == finding.coveredBy }.map { "The blocklist “\($0.name)”" } ?? "Something"
            return "\(name) above matches every connection this rule would, so it never decides. Move this rule higher, or delete it."
        case .appMissing:
            return "The application can’t be found on this Mac, so this rule can’t match anything."
        case .unused:
            return "No connection has matched since \(rule.lastMatchedAt.map { Formatting.shortDate($0) } ?? "it was made")."
        case .programChanged:
            return "The program at this path is different code than when the rule was made, so the rule does not apply to it."
        case .noIdentityCheck:
            return "This rule allows whatever program is at its path. No signature and no code hash is checked, so a replaced file is allowed too."
        case .idlePriority:
            return "No rule or blocklist that this one beats only by priority can apply to the same connections."
        }
    }

    private func comparison(_ rule: Rule, cover: Rule?) -> some View {
        Section(cover == nil ? "Rule" : "Rule and the rule covering it") {
            Grid(alignment: .leadingFirstTextBaseline, horizontalSpacing: Theme.Spacing.l, verticalSpacing: Theme.Spacing.s) {
                if cover != nil {
                    GridRow {
                        Text("")
                        Text("This rule").font(.headline)
                        Text("Covered by").font(.headline)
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
            ("Action", rule.action.title + (rule.isPriority ? " (priority)" : "")),
            ("Application", RuleText.appName(condition.app, appGroups: model.appGroups)),
            ("Server", condition.server.phrase),
            ("Port", condition.port.title),
            ("Protocol", condition.transport.title),
            ("Direction", condition.direction.title),
            ("Network", condition.interface.title),
            ("Countries", condition.geo.phrase ?? "Any"),
            ("Group", groupName(rule)),
            ("State", rule.isEnabled ? "On" : "Off"),
            ("Duration", rule.lifetime.title),
            ("Created", Formatting.shortDate(rule.createdAt)),
            ("Matches", Formatting.count(rule.matchCount)),
            ("Last match", rule.lastMatchedAt.map { Formatting.shortDate($0) } ?? "Never"),
        ]
    }

    @ViewBuilder private func applicationSection(_ rule: Rule) -> some View {
        if case .app(let ref) = rule.condition.app {
            Section("Application") {
                LabeledContent("Installed", value: model.isInstalled(ref) ? "Yes" : "No")
                if let id = ref.bundleID { LabeledContent("Bundle identifier", value: id) }
                if let team = ref.teamID { LabeledContent("Team", value: team) }
                if let path = ref.path { LabeledContent("Path") { Text(path).lineLimit(3).truncationMode(.middle) } }
                LabeledContent("Identified by", value: ref.identifyBy == .signature ? "Code signature" : "Path")
                if !rule.notes.isEmpty { LabeledContent("Notes", value: rule.notes) }
            }
        }
    }

    @ViewBuilder private func trafficSection(_ rule: Rule) -> some View {
        let connections = model.connectionsDecided(by: rule.id)
        Section("Recorded connections (\(connections.count))") {
            if connections.isEmpty {
                Text("None in the recorded history").foregroundStyle(.secondary)
            } else {
                ForEach(connections.prefix(AppModel.tidyDestinationLimit), id: \.id) { c in
                    LabeledContent("\(c.endpoint.displayHost), port \(String(c.endpoint.port))") {
                        Text("\(c.app.name), \(Formatting.shortDate(c.lastSeen))")
                    }
                }
            }
        }
    }

    private func adviceSection(_ rule: Rule) -> some View {
        let advice = model.tidyAdvice(for: rule)
        return Section("On this Mac, from your other rules") {
            LabeledContent("Suggestion") {
                if let action = advice.recommendation {
                    Text("\(action.title) (\(Int((advice.confidence * 100).rounded()))% confidence)")
                        .foregroundStyle(action == rule.action ? Theme.allowed : Theme.attention)
                } else {
                    Text("Not enough to suggest").foregroundStyle(.secondary)
                }
            }
            ForEach(advice.reasons, id: \.self) { Text($0).foregroundStyle(.secondary) }
        }
    }

    private func aiSection(_ rule: Rule, finding: RuleSuggestion) -> some View {
        let id = model.tidyAIID(for: rule)
        return Section("AI explanation") {
            if let text = model.aiExplanation(for: id) {
                Text(text).fixedSize(horizontal: false, vertical: true)
            }
            if let recommendation = model.aiRecommendation(for: id), !model.aiBusy(for: id) {
                LabeledContent("AI suggests") {
                    HStack(spacing: Theme.Spacing.m) {
                        Text(recommendation.label).fontWeight(.semibold)
                        if recommendation == .disable, rule.isEnabled { Button("Turn Off") { model.setRuleEnabled(rule.id, false) } }
                        if recommendation == .delete { Button("Delete…", role: .destructive) { pendingDelete = [rule.id] } }
                    }
                }
            }
            if model.aiBusy(for: id) {
                ProgressView().controlSize(.small)
            } else if model.aiConfigured {
                Button(model.aiExplanation(for: id) == nil ? "Explain" : "Explain Again") { model.askAIAbout(rule: rule, finding: finding) }
            } else {
                LabeledContent("No model set up") {
                    Button("Open Settings") { model.openSettingsWindow() }
                }
            }
        }
    }
}
