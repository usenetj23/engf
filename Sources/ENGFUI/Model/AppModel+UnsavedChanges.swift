import Foundation
import ENGFCore

struct UnsavedChanges {
    var rules: Set<UUID> = [], profiles: Set<UUID> = []
    var groups: Set<UUID> = []
    var settings: [String: PersistOp] = [:]
    var acceptsDefaults = false

    var isEmpty: Bool { rules.isEmpty && profiles.isEmpty && groups.isEmpty && settings.isEmpty && !acceptsDefaults }
    var isSetup: Bool { !rules.isEmpty || !profiles.isEmpty || !groups.isEmpty || acceptsDefaults || settings.values.contains { $0.changesSetup || $0.settingsKeys.contains(StoreKey.appSettings) } }
}

extension AppModel {
    func numbered(_ op: PersistOp) -> Int {
        writeNumber &+= 1
        for key in op.settingsKeys {
            newestWrites[key] = writeNumber
            unsavedChanges.settings[key] = nil
        }
        return writeNumber
    }

    func keepUnsaved(_ write: QueuedWrite, _ error: any Error) {
        switch write.op {
        case .rules(let saved): unsavedChanges.rules.formUnion(saved.map(\.id))
        case .rulesWithLists(let saved, let deleted, _): unsavedChanges.rules.formUnion(saved.map(\.id) + deleted)
        case .deleteRules(let ids): unsavedChanges.rules.formUnion(ids)
        case .groups(let groups): unsavedChanges.groups.formUnion(groups.map(\.id))
        case .profiles(let profiles): unsavedChanges.profiles.formUnion(profiles.map(\.id))
        case .deleteProfile(let id): unsavedChanges.profiles.insert(id)
        case .ruleGroup(let update): unsavedGroupWrites.append(update)
        case .acceptDamagedSettings: unsavedChanges.acceptsDefaults = true
        case .setting, .appSettings, .settingsWithoutMovedKeys, .mcpFingerprints:
            guard let key = write.op.settingsKeys.first, newestWrites[key] == write.number else { return }
            unsavedChanges.settings[key] = write.op
        default: return
        }
        if unsavedChanges.isSetup || !unsavedGroupWrites.isEmpty { unsavedReason = error.localizedDescription }
    }

    func saveUnsavedChanges() {
        guard !unsavedChanges.isEmpty || !unsavedGroupWrites.isEmpty else { if !isSetupLost { unsavedReason = nil }; return }
        let unsaved = unsavedChanges
        unsavedChanges = .init()
        isSavingAgain = true
        defer { isSavingAgain = false }
        if setupCopyProblem == nil { saveRefusedSetup() }
        let kept = groups.filter { unsaved.groups.contains($0.id) }
        if !kept.isEmpty { persist(.groups(kept)) }
        if !unsaved.rules.isEmpty {
            unsavedFold.changed.formUnion(unsaved.rules)
            unsavedFold.deleted.formUnion(unsaved.rules)
            saveUnsavedFold()
        }
        let saved = profiles.filter { unsaved.profiles.contains($0.id) }
        if !saved.isEmpty { persist(.profiles(saved)) }
        for id in unsaved.profiles.subtracting(saved.map(\.id)) { persist(.deleteProfile(id)) }
        if unsaved.acceptsDefaults { persist(.acceptDamagedSettings) }
        for (key, op) in unsaved.settings.sorted(by: { $0.key < $1.key }) {
            if let kind = LiveSetup.Kind(settingKey: key) { persistSetupList(kind) } else { persist(op) }
        }
    }

    func savedAgain() {
        if unsavedChanges.isEmpty, !hasRefusedSetup, !isSetupLost { unsavedReason = nil }
    }
}
