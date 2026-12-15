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

    static let sharedRanges: [CIDR] = [
        "185.199.108.0/22",
        "151.101.0.0/16", "199.232.0.0/16",
        "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "34.107.0.0/16", "34.120.0.0/14",
        "13.224.0.0/14", "18.64.0.0/14", "99.84.0.0/16", "143.204.0.0/16",
        "23.32.0.0/11", "23.192.0.0/11", "2.16.0.0/13", "184.24.0.0/13",
    ].compactMap(CIDR.init)

    public static func isCloudEdgeHost(_ host: String?) -> Bool {
        guard let host = host?.lowercased(), !host.isEmpty else { return false }
        return cloudEdgeSuffixes.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    public static func isSharedAddress(_ ip: String) -> Bool {
        IPAddress(ip).map(isSharedAddress) ?? false
    }

    public static func isSharedAddress(_ address: IPAddress) -> Bool {
        sharedRanges.contains { $0.contains(address) }
    }

    public enum UsageType: String, Sendable, Hashable {
        case contentDelivery, hosting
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
        usageTypes(in: verdict.detail).contains(.contentDelivery) || isSharedAddress(endpoint.ip) || isCloudEdgeHost(endpoint.host)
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
