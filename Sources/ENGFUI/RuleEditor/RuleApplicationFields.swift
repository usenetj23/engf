import ENGFCore
import SwiftUI

struct RuleApplicationFields: View {
    @Environment(AppModel.self) private var model
    @Binding var draft: RuleDraft
    @State private var isPickingApp = false
    @State private var isPickingStarter = false
    @State private var isPickingScript = false
    @State private var isManagingGroups = false
    @State private var unsignedChoice: String?
    @State private var people: [LocalUser] = []

    var body: some View {
        Section {
            Picker(tr("Applies to"), selection: $draft.appKind) {
                Text(tr("Any App")).tag(RuleDraft.AppKind.any)
                Text(tr("One App")).tag(RuleDraft.AppKind.app)
                Text(tr("Application Group")).tag(RuleDraft.AppKind.group)
                Text(tr("Tag")).tag(RuleDraft.AppKind.tag)
                Text(tr("Developer")).tag(RuleDraft.AppKind.developer)
                Text(tr("Apple Services")).tag(RuleDraft.AppKind.appleServices)
            }
            .help(draft.appKind == .appleServices ? RuleText.identity(.appleServices, appGroups: []) : "")
            .onChange(of: draft.appKind) { _, kind in fillIn(kind) }
            choice
            if [.app, .group, .tag].contains(draft.appKind) {
                Toggle(tr("Include helpers and programs it starts"), isOn: $draft.coversHelpers)
            }
            if [.any, .group].contains(draft.appKind) {
                Toggle(tr("Only verified developers"), isOn: $draft.verifiedOnly)
            }
        }
        .task { people = LocalUsers.people() }
        .sheet(isPresented: $isManagingGroups, onDismiss: keepAnExistingGroup) { ApplicationGroupsSheet().environment(model) }
        if draft.appKind == .app, let ref = draft.appRef { identity(ref) }
        Section(tr("Only when")) {
            Picker(tr("Run by"), selection: $draft.owner) { owners }
            if draft.appKind == .app, draft.script != nil || draft.appRef?.path.map(InterpreterScript.isInterpreter) == true { script }
            starter
        }
    }

    private func fillIn(_ kind: RuleDraft.AppKind) {
        if kind == .group, draft.appGroupID == nil { draft.appGroupID = model.appGroups.first?.id }
        if kind == .tag, draft.appTag.isEmpty { draft.appTag = model.appTags.first ?? "" }
        if kind != .app, draft.lifetime == .untilQuit { draft.lifetime = .forever }
    }

    private func keepAnExistingGroup() {
        if !model.appGroups.contains(where: { $0.id == draft.appGroupID }) { draft.appGroupID = model.appGroups.last?.id }
    }


    @ViewBuilder private var choice: some View {
        switch draft.appKind {
        case .any, .appleServices: EmptyView()
        case .app:
            LabeledContent(tr("App")) {
                picker($isPickingApp, label: { appLabel }) { ref in
                    draft.appRef = ref
                    draft.identifyBy = ref.identifyBy
                }
            }
        case .developer:
            LabeledContent(tr("Developer of")) {
                picker($isPickingApp, label: { Text(draft.developer.map { tr("\($0.name) (\($0.teamID))") } ?? tr("Choose an App…")) }, choose: chooseDeveloper)
            }
            if let unsignedChoice {
                Text(tr("\(unsignedChoice) has no developer signature.")).font(.callout).foregroundStyle(Theme.attention)
            }
        case .tag:
            Picker(tr("Tag"), selection: $draft.appTag) {
                if !model.appTags.contains(draft.appTag) { Text(draft.appTag.isEmpty ? tr("Choose…") : draft.appTag).tag(draft.appTag) }
                ForEach(model.appTags, id: \.self) { Text($0).tag($0) }
            }
            .help(tr("Every program of every application group that carries this tag. Tags are set in Application Groups."))
        case .group:
            if !model.appGroups.isEmpty {
                Picker(tr("Group"), selection: $draft.appGroupID) {
                    if draft.appGroupID == nil { Text(tr("Choose…")).tag(UUID?.none) }
                    ForEach(model.appGroups) { Text(tr("\($0.name) (\($0.members.count))")).tag(UUID?.some($0.id)) }
                }
            }
            LabeledContent(tr("Application groups")) {
                Button(model.appGroups.isEmpty ? tr("New App Group…") : tr("Manage…")) { isManagingGroups = true }
            }
        }
    }

    private func picker<Content: View>(_ isShown: Binding<Bool>, @ViewBuilder label: () -> Content, choose: @escaping (AppRef) -> Void) -> some View {
        Button { isShown.wrappedValue = true } label: { label() }
            .popover(isPresented: isShown, arrowEdge: .bottom) {
                AppPickerPopover { candidate in
                    choose(candidate.ref())
                    isShown.wrappedValue = false
                }
                .environment(model)
            }
    }

    private var appLabel: some View {
        HStack(spacing: Theme.Spacing.s) {
            if let ref = draft.appRef { AppIconTile(ref: ref, size: 18) }
            Text(draft.appRef?.name ?? tr("Choose…"))
        }
    }

    private func chooseDeveloper(_ ref: AppRef) {
        guard let team = ref.teamID else { unsignedChoice = ref.name; return }
        unsignedChoice = nil
        draft.developer = DeveloperRef(teamID: team, name: model.developerName(team: team) ?? ref.name)
    }


    private func identity(_ ref: AppRef) -> some View {
        let byPath = ref.bundleID == nil || draft.identifyBy == .path
        let versioned = ref.path.flatMap { VersionedPath.isPattern($0) ? $0 : VersionedPath.pattern(for: $0) }
        return Section(tr("Identity")) {
            if ref.bundleID == nil {
                LabeledContent(tr("Identify by"), value: tr("Executable path"))
            } else {
                Picker(tr("Identify by"), selection: $draft.identifyBy) {
                    Text(tr("Code signature")).tag(IdentifyBy.signature)
                    Text(tr("Executable path")).tag(IdentifyBy.path)
                }
                .pickerStyle(.segmented)
                .help(tr("Code signature is recommended: the rule keeps working after updates and when the app is moved. A path is for unsigned tools: eNGF asks again if the file changes or moves."))
            }
            if let path = draft.anyVersion ? versioned ?? ref.path : ref.path {
                LabeledContent(tr("Path")) { Text(path).font(.egMonoSmall).lineLimit(2).truncationMode(.middle).textSelection(.enabled).help(path) }
            }
            if byPath, versioned != nil { Toggle(tr("Any version"), isOn: $draft.anyVersion) }
            if byPath, !draft.anyVersion {
                Toggle(tr("Allow updates at this path"), isOn: $draft.allowUpdatesAtPath)
                    .help(tr("When off, the rule applies only to the program as it is now. If the file is replaced, the rule stops applying and eNGF asks again."))
            }
        }
    }


    @ViewBuilder private var owners: some View {
        let me = getuid()
        let others = people.filter { $0.id != me }
        Text(tr("Anyone")).tag(ProcessOwner?.none)
        Text(tr("Me")).tag(ProcessOwner?.some(.user(me)))
        Text(tr("System")).tag(ProcessOwner?.some(.system))
        ForEach(others) { Text($0.name).tag(ProcessOwner?.some(.user($0.id))) }
        if case .user(let id)? = draft.owner, id != me, !others.contains(where: { $0.id == id }) {
            Text(LocalUsers.name(for: id)).tag(ProcessOwner?.some(.user(id)))
        }
    }

    private var script: some View {
        LabeledContent(tr("Running the script")) {
            HStack(spacing: Theme.Spacing.s) {
                Button(draft.script?.name ?? tr("Any")) { isPickingScript = true }
                    .help(draft.script?.path ?? "")
                    .fileImporter(isPresented: $isPickingScript, allowedContentTypes: [.item]) { result in
                        if case .success(let file) = result { draft.script = ScriptRef.file(at: file.path) }
                    }
                if draft.script != nil { Button(tr("Clear##choice")) { draft.script = nil } }
            }
        }
    }

    @ViewBuilder private var starter: some View {
        LabeledContent(tr("Started by")) {
            HStack(spacing: Theme.Spacing.s) {
                picker($isPickingStarter, label: { Text(draft.viaRef?.name ?? tr("Anything")) }) { draft.chooseStarter($0) }
                if draft.viaRef != nil { Button(tr("Clear##choice")) { draft.viaRef = nil } }
            }
        }
        if draft.viaRef != nil {
            Toggle(tr("Also through other programs"), isOn: $draft.viaAnyDepth)
                .help(tr("Includes what the programs it starts start themselves, such as a tool run by a script"))
        }
    }
}
