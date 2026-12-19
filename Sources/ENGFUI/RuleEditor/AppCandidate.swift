import ENGFCore
import Foundation

nonisolated struct AppCandidate: Identifiable, Hashable, Sendable {
    enum Source: Int, Sendable { case seen, running, installed, chosen }

    static let plainTile = "#8E8E93"

    let name: String
    let bundleID: String?
    var path: String?
    let source: Source
    let teamID: String?
    let tileHex: String
    let defaultIdentifyBy: IdentifyBy

    var id: String {
        bundleID ?? path ?? name
    }

    init(name: String, bundleID: String?, path: String?, source: Source,
         teamID: String? = nil, tileHex: String = AppCandidate.plainTile, defaultIdentifyBy: IdentifyBy = .signature) {
        self.name = name
        self.bundleID = bundleID
        self.path = path
        self.source = source
        self.teamID = teamID
        self.tileHex = tileHex
        self.defaultIdentifyBy = defaultIdentifyBy
    }

    init(identity app: AppIdentity) {
        let recorded = app.ref()
        self.init(name: app.name, bundleID: app.bundleID, path: app.path, source: .seen,
                  teamID: recorded.teamID, tileHex: app.tileHex, defaultIdentifyBy: recorded.identifyBy)
    }

    init(ref app: AppRef, source: Source = .chosen) {
        self.init(name: app.name, bundleID: app.bundleID, path: app.path, source: source,
                  teamID: app.teamID, tileHex: app.tileHex, defaultIdentifyBy: app.identifyBy)
    }

    func ref(identifyBy choice: IdentifyBy? = nil) -> AppRef {
        var method = bundleID == nil ? IdentifyBy.path : choice ?? defaultIdentifyBy
        var team = teamID
        if let path, bundleID != nil, source != .seen {
            let signature = AppCatalog.resolver.identity(executablePath: path).signing
            if !signature.isVerified { method = .path } else if team == nil { team = signature.teamID }
        }
        return AppRef(name: name, tileHex: tileHex, bundleID: bundleID, teamID: team, path: path, identifyBy: method)
    }
}
