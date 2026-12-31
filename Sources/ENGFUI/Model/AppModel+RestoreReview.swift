import ENGFCore
import Foundation

extension AppModel {
    func whatRestoreWeakens(_ backup: SettingsBackup, takingEverything: Bool) -> [String] {
        let taken = takingEverything ? settings.takingEverything(from: backup.settings) : backup.settings.keepingLocal(from: settings)
        let theirs = RestoreQuestion.Setup(backup, profiles: Self.withSingleFallback(backup.profiles), active: profileAfterRestore(backup)?.id)
        let question = RestoreQuestion(here: settings.ruleSyncID, switched: settings.switchProfilesAutomatically, switching: taken.switchProfilesAutomatically, takesEverything: takingEverything,
                                       bound: profileNetworks.filter { !$0.value.isEmpty }.map(\.key), file: backup.settings, taken: taken, mine: RestoreQuestion.Setup(self), theirs: theirs)
        return settings.loweredProtection(by: taken) + (question.answer() ?? [tr("it could not be read")])
    }

    static func deniesLeftOut(of file: AppSettings, by taken: AppSettings) -> [String] {
        guard let count = taken.deniedProgramsLeftOut(of: file) else { return [tr("it could not be read")] }
        return count > 0 ? [RestoreFinding.deniesLeftOut(count)] : []
    }

    func profileAfterRestore(_ backup: SettingsBackup) -> Profile? {
        let named = backup.values[StoreKey.activeProfileID].flatMap(UUID.init(uuidString:))
        let ordered = Self.withSingleFallback(backup.profiles.sorted { $0.sortOrder < $1.sortOrder })
        return ordered.first { $0.id == named } ?? ordered.first { isHere($0.machineID) } ?? ordered.first
    }
}
