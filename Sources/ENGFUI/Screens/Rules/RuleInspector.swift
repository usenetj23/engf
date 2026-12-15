import SwiftUI
import ENGFCore

extension RulesScreen {
    @ViewBuilder
    func inspectorContent(suggestions: [UUID: RuleSuggestionKind]) -> some View {
        let selected = orderedRules(selection)
        if selected.isEmpty {
            ContentUnavailableView("No Rule Selected", systemImage: "sidebar.trailing",
                                   description: Text("Select a rule to see how it works and how it is evaluated."))
        } else if selected.count == 1, let rule = selected.first {
            RuleInspector(rule: rule, suggestion: suggestions[rule.id],
                          onEdit: { model.presentRuleEditor(editing: rule) },
                          onDuplicate: { duplicate([rule.id]) },
                          onDelete: { requestDelete([rule.id]) })
        } else {
            RuleSelectionInspector(rules: selected,
                                   onEnable: { setEnabled(selection, $0) },
                                   onDuplicate: { duplicate(selection) },
                                   onMove: { moveRules(selected.map(\.id), to: $0) },
                                   onDelete: { requestDelete(selection) })
        }
    }
}

struct RuleInspector: View {
    @Environment(AppModel.self) private var model
    let rule: Rule
    let suggestion: RuleSuggestionKind?
    let onEdit: () -> Void
    let onDuplicate: () -> Void
    let onDelete: () -> Void

    @State private var confirmSuggestionDelete = false

    private var group: RuleGroup? { model.group(id: rule.groupID) }
    private var pathIdentity: String? {
        guard case .app(let ref) = rule.condition.app, ref.identifyBy == .path else { return nil }
        if ref.path.map(VersionedPath.isPattern) == true { return ref.teamID == nil ? "Any version at this path" : "Any version at this path, signed by the same developer" }
        return ref.pinnedHash == nil ? "Any program at this path" : "Only the build seen when the rule was made"
    }
    private var sentence: String { RuleSentence.make(rule, appGroups: model.appGroups, routeText: model.routeText) }
    private var aiID: String { AppModel.aiRuleID(rule) }

    var body: some View {
        Form {
            Section {
                VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                    if let group {
                        HStack(spacing: 6) {
                            RoundedRectangle(cornerRadius: 3, style: .continuous).fill(Theme.color(for: group.color)).frame(width: 8, height: 8).accessibilityHidden(true)
                            Text(group.name + (group.isEnabled ? "" : " (off)")).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                        }
                    }
                    Text(model.ruleTitle(rule)).font(.headline).textSelection(.enabled)
                    Text(sentence).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                }
                Picker("Action", selection: Binding(get: { rule.action }, set: { model.setRuleAction(rule.id, $0) })) {
                        ForEach(RuleAction.allCases.filter { $0 != .pass || rule.action == .pass }) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                if rule.isUnapproved {
                    Button { model.approveRule(rule.id) } label: {
                        Label("Approve Rule", systemImage: "checkmark.seal").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
                }
                Toggle("Enabled", isOn: Binding(get: { rule.isEnabled }, set: { model.setRuleEnabled(rule.id, $0) }))
                Toggle("Priority rule", isOn: Binding(get: { rule.isPriority }, set: { model.setRulePriority(rule.id, $0) }))
                    .disabled(model.isTopToBottom)
            }

            Section("Application") {
                HStack(spacing: Theme.Spacing.m) {
                    appIcon
                    VStack(alignment: .leading, spacing: 1) {
                        Text(RuleText.appName(rule.condition.app, appGroups: model.appGroups)).fontWeight(.semibold)
                        Text(RuleText.identity(rule.condition.app, appGroups: model.appGroups)).font(.caption).foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if let identity = pathIdentity { LabeledContent("Program", value: identity) }
                if rule.coversHelpers == true { LabeledContent("Helpers", value: "Included") }
                if case .app(let ref) = rule.condition.app {
                    TextField("Note", text: Binding(get: { model.note(for: ref) }, set: { model.setNote($0, for: ref) }), axis: .vertical)
                }
            }

            Section("Connection") {
                LabeledContent("Server") { Text("\(rule.condition.server.kindTitle): \(rule.condition.server.phrase)").font(.callout).textSelection(.enabled) }
                LabeledContent("Port and protocol", value: model.portText(rule.condition))
                LabeledContent("Direction", value: rule.condition.direction.accessibilityTitle)
                LabeledContent("Interface", value: rule.condition.interface.displayTitle)
                if let exit = rule.exitCountry {
                    LabeledContent("Exit country", value: exit.countries.map { CountryCatalog.name(of: $0) }.joined(separator: ", "))
                    LabeledContent("Exit country unknown", value: exit.whenUnknown.title)
                }
                if let vpn = rule.vpn { LabeledContent("VPN", value: vpn == .required ? "Only through VPN" : "Allowed without VPN") }
                if rule.condition.geo != .any {
                    LabeledContent(rule.condition.geo.isExclusion ? "Every country except" : "Countries") {
                        VStack(alignment: .trailing, spacing: 2) {
                            ForEach(rule.condition.geo.codes, id: \.self) { code in
                                HStack(spacing: Theme.Spacing.xs) {
                                    CountryFlagImage(code: code, width: 16)
                                    Text(CountryCatalog.name(of: code))
                                }
                            }
                        }
                    }
                }
            }

            if case .interface(let primary)? = rule.routeVia, let fallback = rule.linkFallback {
                Section("Link Quality Switch") {
                    LabeledContent("Rule", value: fallback.phrase(primary: primary))
                    if let state = model.linkQualityDescription(of: rule) {
                        LabeledContent("Using", value: state.state)
                        Text(state.detail).font(.callout).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                }
            }

            let serviceInfos = AppleServiceInfo.infos(matching: rule)
        if !serviceInfos.isEmpty {
            Section("Information") {
                ForEach(serviceInfos, id: \.self) { info in
                    VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
                        Text(info.domains.joined(separator: ", "))
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(Theme.accent)
                            .textSelection(.enabled)
                        Text(info.text)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                Text("Hosts as listed by Apple for macOS and its services.")
                    .font(.caption2)
                    .foregroundStyle(.tertiary)
            }
        }
        Section("Scope") {
                LabeledContent("Expires", value: rule.lifetime == .forever ? "Never" : rule.lifetime.title)
                if case .until = rule.lifetime {
                    LabeledContent("Time left") { TimeLeftTag(lifetime: rule.lifetime) }
                }
                if let group { LabeledContent("Profiles", value: model.profileSummary(for: group)) }
                if let id = rule.exceptionForBlocklistID, let list = model.blocklists.first(where: { $0.id == id }) {
                    LabeledContent("Exception for", value: list.name)
                }
            }

            if !rule.notes.isEmpty {
                Section("Notes") { Text(rule.notes).font(.callout).textSelection(.enabled) }
            }

            Section("How this rule is evaluated") {
                Text(model.explanation(for: rule)).font(.callout).fixedSize(horizontal: false, vertical: true)
                if let suggestion { suggestionRow(suggestion) }
            }

            if model.aiConfigured || model.aiExplanation(for: aiID) != nil || model.aiBusy(for: aiID) {
                Section("AI Explanation") {
                    if model.aiBusy(for: aiID) {
                        HStack(spacing: Theme.Spacing.s) {
                            ProgressView().controlSize(.small)
                            Text("Asking the model…").font(.caption).foregroundStyle(.secondary)
                        }
                    } else if let text = model.aiExplanation(for: aiID) {
                        Text(text).font(.callout).fixedSize(horizontal: false, vertical: true)
                        if let recommendation = model.aiRecommendation(for: aiID) {
                            Text("AI suggests: \(recommendation.label)").font(.callout.weight(.semibold))
                        }
                        Button("Ask again") { model.clearAIExplanation(for: aiID); model.askAIAbout(rule: rule) }
                            .controlSize(.small)
                    } else {
                        Button("Explain this rule", systemImage: "sparkles") { model.askAIAbout(rule: rule) }
                            .controlSize(.small)
                    }
                }
            }

            Section("Activity") {
                LiveRuleNumbers(rule: rule) { activity in
                    Grid(horizontalSpacing: Theme.Spacing.m) {
                        GridRow {
                            stat("Matches", Formatting.count(activity.matches))
                            stat("Last match", activity.lastMatched == nil ? "Never" : Formatting.relativeTime(from: activity.lastMatched))
                            stat("Created", Formatting.shortDate(rule.createdAt))
                        }
                    }
                }
            }

            Section {
                if model.isBuiltIn(rule) {
                    HStack {
                        Button("Duplicate", action: onDuplicate)
                        Spacer()
                        Button("Restore Built-in Rules") { model.restoreBuiltInRules() }
                            .disabled(model.changedBuiltInRuleCount == 0)
                    }
                } else {
                    HStack {
                        Button("Edit…", action: onEdit)
                        Button("Duplicate", action: onDuplicate)
                        Spacer()
                        Button("Delete…", role: .destructive, action: onDelete)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .confirmationDialog("Delete this rule?", isPresented: $confirmSuggestionDelete, titleVisibility: .visible) {
            Button("Delete Rule", role: .destructive) { model.deleteRule(rule.id) }
            Button("Cancel", role: .cancel) {}
        } message: { Text("“\(model.ruleTitle(rule))” will be removed. This can’t be undone.") }
    }

    @ViewBuilder private var appIcon: some View {
        switch rule.condition.app {
        case .app(let ref): AppIconTile(ref: ref, size: 32)
        case .any: Image(systemName: "app.dashed").font(.title2).frame(width: 32, height: 32).foregroundStyle(.secondary).accessibilityHidden(true)
        case .group, .tag: Image(systemName: "square.stack.3d.up").font(.title2).frame(width: 32, height: 32).foregroundStyle(.secondary).accessibilityHidden(true)
        case .developer: Image(systemName: "signature").font(.title2).frame(width: 32, height: 32).foregroundStyle(.secondary).accessibilityHidden(true)
        case .appleServices: Image(systemName: "lock.shield.fill").font(.title2).frame(width: 32, height: 32).foregroundStyle(Theme.accent).accessibilityHidden(true)
        }
    }

    private func stat(_ title: String, _ value: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.callout.weight(.semibold)).tabularNumbers().lineLimit(1).minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private func suggestionRow(_ kind: RuleSuggestionKind) -> some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            HStack { TagLabel(kind.tag, tone: kind.tone); Text("Tidy Up suggestion").font(.caption).foregroundStyle(.secondary) }
            HStack {
                if rule.isEnabled { Button("Turn Off") { model.setRuleEnabled(rule.id, false) } }
                Button("Delete…", role: .destructive) { confirmSuggestionDelete = true }
            }
        }
    }
}

struct RuleSelectionInspector: View {
    @Environment(AppModel.self) private var model
    let rules: [Rule]
    let onEnable: (Bool) -> Void
    let onDuplicate: () -> Void
    let onMove: (RuleGroup) -> Void
    let onDelete: () -> Void

    var body: some View {
        Form {
            Section {
                Text("\(rules.count) rules selected").font(.headline)
                LabeledContent("Allow", value: "\(rules.filter { $0.action == .allow }.count)")
                LabeledContent("Deny", value: "\(rules.filter { $0.action == .deny }.count)")
                LabeledContent("Ask", value: "\(rules.filter { $0.action == .ask }.count)")
                LabeledContent("Turned off", value: "\(rules.filter { !$0.isEnabled }.count)")
                LabeledContent("Matches", value: Formatting.count(rules.reduce(0) { $0 + $1.matchCount }))
            }
            .tabularNumbers()
            Section("Actions") {
                HStack {
                    Button("Turn On") { onEnable(true) }.disabled(rules.allSatisfy(\.isEnabled))
                    Button("Turn Off") { onEnable(false) }.disabled(rules.allSatisfy { !$0.isEnabled })
                }
                Menu("Move to Group") {
                    ForEach(model.groups) { group in
                        Button(group.name) { onMove(group) }.disabled(rules.allSatisfy { $0.groupID == group.id })
                    }
                }
                Button("Duplicate", action: onDuplicate)
                Button("Delete…", role: .destructive, action: onDelete)
            }
        }
        .formStyle(.grouped)
    }
}
