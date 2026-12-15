public enum RuleSearchScope: CaseIterable, Sendable, Hashable {
    case all, application, server, folder, bundleID, notes

    var title: String {
        switch self {
        case .all: "All"
        case .application: "Application"
        case .server: "Server"
        case .folder: "Folder"
        case .bundleID: "Bundle ID"
        case .notes: "Notes"
        }
    }
}
