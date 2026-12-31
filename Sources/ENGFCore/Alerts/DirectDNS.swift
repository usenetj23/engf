import Foundation

public enum DirectDNS {
    static let systemResolverID = "com.apple.mDNSResponder"
    static let systemResolverPath = "/usr/sbin/mDNSResponder"

    static func isSystemOrOwn(_ app: AppIdentity, ownBundleID: String, ownTeamID: String? = OwnSignature.teamID) -> Bool {
        if app.signing.kind == .appleSystem, app.path == systemResolverPath || app.signing.identifier == systemResolverID { return true }
        guard SharedInfrastructure.isSignedByOwnTeam(app, ownTeamID: ownTeamID) else { return false }
        let ids = [app.bundleID, app.helperBundleID, app.signing.identifier].compactMap { $0 }
        return ids.contains { $0 == ownBundleID || $0.hasPrefix(ownBundleID + ".") }
    }
}
