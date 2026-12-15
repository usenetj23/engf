import Foundation
import ENGFCore

extension AppModel {
    private static let libraryFindingLimit = 32

    func checkLoadedLibraries(for alert: PendingAlert) async {
        guard let pid = alert.pid, unsignedLibraryFindings[alert.id] == nil else { return }
        if unsignedLibraryFindings.count >= Self.libraryFindingLimit { unsignedLibraryFindings.removeAll() }
        unsignedLibraryFindings[alert.id] = []
        let found = await Self.unsignedLibraries(pid: pid, program: alert.app)
        unsignedLibraryFindings[alert.id] = found ?? []
    }

    func loadedLibraryWarning(for alert: PendingAlert) -> ProgramWarning? {
        ProgramWarning.unsignedLibraries(unsignedLibraryFindings[alert.id] ?? [])
    }

    @concurrent private static func unsignedLibraries(pid: Int32, program: AppIdentity) async -> [String]? {
        LoadedLibraries.unsigned(inProcess: pid, running: program)
    }
}
