import Foundation

public enum SharedInfrastructure {
    public static let cloudEdgeSuffixes: [String] = [
        "blob.core.windows.net", "azureedge.net", "azurewebsites.net", "trafficmanager.net", "cloudapp.azure.com",
        "sharepoint.com", "onedrive.com", "1drv.com",
        "googlevideo.com", "c.youtube.com", "r2.dev", "ytimg.com", "ggpht.com", "googleusercontent.com", "gvt1.com", "gvt2.com", "1e100.net",
        "appspot.com", "run.app",
        "cloudfront.net", "amazonaws.com", "awsglobalaccelerator.com",
        "akamaiedge.net", "akamai.net", "akamaihd.net", "akamaized.net", "edgekey.net", "edgesuite.net",
        "fastly.net", "fastlylb.net", "fastly.com",
        "cloudflare.net", "workers.dev", "pages.dev",
        "github.io", "githubusercontent.com", "githubassets.com",
        "cdn77.org", "b-cdn.net", "stackpathcdn.com", "edgecastcdn.net", "llnwd.net",
    ]

    static let cloudEdges = DomainList(cloudEdgeSuffixes)

    public static func isCloudEdgeHost(_ host: String?) -> Bool {
        host.map(cloudEdges.contains) ?? false
    }

    public static func isSharedAddress(_ ip: String) -> Bool {
        IPAddress(ip).map(isSharedAddress) ?? false
    }

    public static func isSharedAddress(_ address: IPAddress) -> Bool { AlertCore.isShared(address) }

    public enum UsageType: String, Sendable, Hashable {
        case contentDelivery, hosting
    }

    private static let deliveryWords = WordList(["content delivery", "cdn"])

    static func isContentDelivery(_ detail: String) -> Bool {
        deliveryWords.isIn(detail) && usageTypes(in: detail).contains(.contentDelivery)
    }

    public static func usageTypes(in detail: String) -> Set<UsageType> {
        let flat = detail.lowercased()
            .replacingOccurrences(of: " / ", with: "/")
            .replacingOccurrences(of: "/ ", with: "/")
            .replacingOccurrences(of: " /", with: "/")
        var found: Set<UsageType> = []
        if flat.contains("content delivery network") || flat.contains("content delivery") { found.insert(.contentDelivery) }
        if flat.contains("data center/web hosting") || flat.contains("data center/webhosting")
            || flat.contains("datacenter/web hosting") || flat.contains("web hosting/transit") { found.insert(.hosting) }
        let words = flat.split { !$0.isLetter && !$0.isNumber }.map(String.init)
        if words.contains("cdn") { found.insert(.contentDelivery) }
        return found
    }

    public static func isShared(verdict: ThreatIntelVerdict, endpoint: Endpoint) -> Bool {
        isSharedAddress(endpoint.ip) || isCloudEdgeHost(endpoint.host) || isContentDelivery(verdict.detail)
    }

    public static func suggestionStatus(of verdict: ThreatIntelVerdict) -> ThreatIntelVerdict.Status? {
        if isSharedAddress(verdict.ip) || verdict.provider == .abuseipdb && isContentDelivery(verdict.detail) { return nil }
        return verdict.provider == .otx && verdict.status == .malicious ? .suspicious : verdict.status
    }

    public static func isOwnTraffic(_ app: AppIdentity, ownBundleID: String = FilterIPC.appBundleID,
                                    ownTeamID: String? = OwnSignature.teamID) -> Bool {
        guard isSignedByOwnTeam(app, ownTeamID: ownTeamID), let id = app.bundleID else { return false }
        return id == ownBundleID || id.hasPrefix(ownBundleID + ".")
    }

    public static func isSignedByOwnTeam(_ app: AppIdentity, ownTeamID: String? = OwnSignature.teamID) -> Bool {
        guard let ownTeamID, !ownTeamID.isEmpty else { return false }
        return app.signing.kind == .developerID && app.signing.teamID == ownTeamID
    }
}
