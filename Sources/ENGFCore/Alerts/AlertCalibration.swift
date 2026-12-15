import Foundation

public enum AlertCalibration {
    static let knownServiceSuffixes: [String] = [
        "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "rubygems.org",
        "golang.org", "go.dev", "docker.io", "docker.com", "maven.org", "gradle.org", "brew.sh",
        "slack.com", "slack-edge.com", "slack-msgs.com",
        "onecdn.static.microsoft", "officecdn.microsoft.com", "delivery.mp.microsoft.com",
        "apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "googleapis.com",
    ]

    static func matches(_ host: String?, _ suffixes: [String]) -> Bool {
        guard let host = host.map(DomainName.normalize), !host.isEmpty else { return false }
        return suffixes.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    public static func isKnownService(_ endpoint: Endpoint) -> Bool { matches(endpoint.host, knownServiceSuffixes) }

    public static func isAIAgentToItsProvider(_ c: Connection) -> Bool {
        AIWatch.isExpectedAIClient(c.app.name) && AIWatch.matchKey(host: c.endpoint.host) != nil
    }

    public static func isAllowedByNamedRule(_ c: Connection, rules: [String: Rule]) -> Bool {
        guard case .rule(let id) = c.verdict.source, let rule = rules[id.uuidString], rule.isEnabled, rule.action == .allow else { return false }
        switch rule.condition.app {
        case .app, .developer, .group: break
        case .any, .tag, .appleServices: return false
        }
        switch rule.condition.server {
        case .host, .domain: return true
        default: return false
        }
    }

    public static func rulesIndex(_ rules: [Rule]) -> [String: Rule] {
        Dictionary(rules.map { ($0.id.uuidString, $0) }, uniquingKeysWith: { first, _ in first })
    }


    static let appleUploaders: Set<String> = ["networkquality", "nsurlsessiond", "cloudd", "bird", "backupd", "accountsd", "photolibraryd", "mediaanalysisd"]
    static let appleSuffixes = ["apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "icloud-content.com", "apple-cloudkit.com"]

    static let syncClients: [(names: [String], suffixes: [String])] = [
        (["onedrive"], ["sharepoint.com", "onedrive.com", "1drv.com", "live.com", "microsoft.com", "office.com", "blob.core.windows.net"]),
        (["dropbox"], ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"]),
        (["google drive", "googledrivefs", "backup and sync"], ["google.com", "googleapis.com", "googleusercontent.com"]),
        (["box", "box drive"], ["box.com", "boxcloud.com"]),
    ]

    public static func expectedUpload(_ c: Connection) -> String? {
        let name = c.app.name.lowercased(), host = c.endpoint.host
        if isAIAgentToItsProvider(c) { return "AI agent to its own provider" }
        if c.app.id == AppIdentity.kernel.id || (name == "macos kernel" && c.app.signing.kind == .appleSystem) {
            return "kernel traffic without a program behind it"
        }
        if c.app.signing.kind == .appleSystem {
            if name == "networkquality", matches(host, appleSuffixes) { return "Apple network quality test" }
            if appleUploaders.contains(name), matches(host, appleSuffixes) { return "Apple system service to Apple" }
            if name == "notarytool", let h = host, h.hasPrefix("notary-submissions") { return "Apple notarization upload" }
            if name == "dataaccessd", host != nil { return "account sync service to an account server" }
        }
        if c.app.signing.isVerified, let entry = syncClients.first(where: { $0.names.contains(name) }), matches(host, entry.suffixes) {
            return "sync client to its own service"
        }
        return nil
    }


    static let benchmarkResolverAddresses: Set<String> = Set(DNSBenchmarkResolvers.all.map(\.address))

    public static func isBlockedOnlyAsSharedAddress(_ c: Connection) -> Bool {
        guard c.endpoint.host != nil, case .blocklist(_, let entry) = c.verdict.source,
              IPAddress(entry) != nil || CIDR(entry) != nil else { return false }
        return SharedInfrastructure.isSharedAddress(c.endpoint.ip)
    }

    public static func isOwnTraffic(_ c: Connection) -> Bool {
        if SharedInfrastructure.isOwnTraffic(c.app) { return true }
        let isENGF = (c.app.name == "eNGF" || c.app.path.contains("/eNGF.app/")) && SharedInfrastructure.isSignedByOwnTeam(c.app)
        return isENGF && benchmarkResolverAddresses.contains(c.endpoint.ip)
    }
}
