import Foundation

public enum AppleServices {
    public static let groupID = UUID(uuidString: "A99E5E7C-0000-4000-8000-0000000A991E")!
    public static let legacyRuleID = UUID(uuidString: "A99E5E7C-0001-4000-8000-0000000A991E")!
    public static let groupName = stored("Apple Services")
    public static var title: String { shown(storedTitle) }
    static let storedTitle = stored("Apple services")

    private static let serviceFolders = ["/System/Library/", "/Library/Apple/", "/usr/libexec/", "/usr/sbin/"]
    private static let cryptexMounts = ["/System/Cryptexes/OS", "/System/Volumes/Preboot/Cryptexes/OS"]
    private static let refusedPlaces = [
        "/JavaScriptCore.framework/", "/Python.framework/", "/Ruby.framework/", "/Tcl.framework/", "/WebKit.framework/",
        "/System/Library/Perl/", "/System/Library/Tcl/",
        "/usr/libexec/apache2/", "/usr/libexec/postfix/",
    ]
    private static let refusedNames: Set<String> = [
        "sftp-server", "ssh-keysign", "sshd", "sshd-auth", "sshd-session", "tftpd", "ftp-proxy",
        "apachectl", "httpd", "httpd-wrapper", "postfix", "sendmail", "slapd",
        "nsurlsessiond", "qlmanage",
    ]

    public static func contains(_ app: AppIdentity) -> Bool {
        guard app.signing.kind == .appleSystem, app.id != AppIdentity.kernel.id else { return false }
        let path = pathOutsideCryptex(app.path)
        guard serviceFolders.contains(where: { path.hasPrefix($0) }) else { return false }
        let folders = path.split(separator: "/")
        guard let program = folders.last, folders.allSatisfy({ $0 != ".." && $0 != "bin" && $0 != "Applications" }) else {
            return false
        }
        return !refusedNames.contains(String(program)) && refusedPlaces.allSatisfy { !path.contains($0) }
    }

    private static func pathOutsideCryptex(_ path: String) -> String {
        for mount in cryptexMounts where path.hasPrefix(mount + "/") { return String(path.dropFirst(mount.count)) }
        return path
    }

    public static let iCloudGroupID = UUID(uuidString: "A99E5E7C-0000-4000-8000-0000000A991F")!
    public static let iCloudGroupName = stored("Apple iCloud")
    public static let dnsRuleID = UUID(uuidString: "A99E5E7C-0002-4000-8000-000000000000")!
    public static let domains = ["apple", "apple-cloudkit.com", "apple-mapkit.com", "apple.com", "apple.news",
                                 "cdn-apple.com", "mzstatic.com"]
    public static let iCloudDomains = ["icloud-content.com", "icloud.com"]
    public static let systemResolverPath = "/usr/sbin/mDNSResponder"

    public static func group(sortOrder: Int) -> RuleGroup { builtInGroup(groupID, groupName, sortOrder) }

    public static func iCloudGroup(sortOrder: Int) -> RuleGroup { builtInGroup(iCloudGroupID, iCloudGroupName, sortOrder) }

    private static func builtInGroup(_ id: UUID, _ name: String, _ sortOrder: Int) -> RuleGroup {
        RuleGroup(id: id, name: name, color: .gray, sortOrder: sortOrder)
    }

    public static func rules(createdAt: Date) -> [Rule] {
        let allowed = domains.enumerated().map { index, domain in
            domainRule(domain, id: ruleID(2, index + 1), port: .any, groupID: groupID, sortOrder: index, createdAt: createdAt)
        }
        let resolver = AppRef(name: "mDNSResponder", path: systemResolverPath, identifyBy: .path)
        let dns = Rule(id: dnsRuleID, action: .allow,
                       condition: RuleCondition(app: .app(resolver), server: .any, port: .single(53), direction: .outgoing),
                       createdAt: createdAt, groupID: groupID, sortOrder: domains.count)
        return allowed + [dns]
    }

    public static func iCloudRules(createdAt: Date) -> [Rule] {
        iCloudDomains.enumerated().map { index, domain in
            domainRule(domain, id: ruleID(3, index + 1), port: .single(443), groupID: iCloudGroupID, sortOrder: index,
                       createdAt: createdAt)
        }
    }

    public static func legacyRule(createdAt: Date) -> Rule {
        Rule(id: legacyRuleID, notes: legacyRuleNotes, action: .allow, condition: RuleCondition(app: .appleServices),
             createdAt: createdAt, groupID: groupID)
    }

    private static let legacyRuleNotes = "Background services that are part of macOS, such as iCloud, push notifications, "
        + "time and software update. Apps you open, web content and command line tools are not included."

    public static func isUntouchedLegacyRule(_ rule: Rule) -> Bool {
        let shipped = legacyRule(createdAt: rule.createdAt)
        return rule.id == shipped.id && rule.condition == shipped.condition && rule.action == shipped.action
            && rule.isEnabled && !rule.isPriority && rule.lifetime == shipped.lifetime
    }

    private static func ruleID(_ set: Int, _ index: Int) -> UUID {
        UUID(uuidString: String(format: "A99E5E7C-%04X-4000-8000-%012X", set, index))!
    }

    private static func domainRule(_ domain: String, id: UUID, port: PortMatcher, groupID: UUID, sortOrder: Int,
                                   createdAt: Date) -> Rule {
        Rule(id: id, action: .allow, condition: RuleCondition(server: .domain(domain), port: port, direction: .outgoing),
             createdAt: createdAt, groupID: groupID, sortOrder: sortOrder)
    }
}
