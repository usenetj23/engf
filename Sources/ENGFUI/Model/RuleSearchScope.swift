public enum RuleSearchScope: CaseIterable, Sendable, Hashable {
    case all, application, server, folder, bundleID, notes

    var title: String {
        switch self {
        case .all: tr("All")
        case .application: tr("Application")
        case .server: tr("Server")
        case .folder: tr("Folder")
        case .bundleID: tr("Bundle ID")
        case .notes: tr("Notes")
        }
    }
}
