import Foundation

public enum LuLuImport {
    private static let userMade = 3
    private static let developerID = 3
    private static let appleSigned = 1

    public static func looksLikeExport(_ data: Data) -> Bool {
        guard data.count <= RuleFileImport.maxBytes,
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let first = root.values.lazy.compactMap({ ($0 as? [[String: Any]])?.first }).first
        else { return false }
        return first["endpointAddr"] is String && first["path"] is String && first["action"] != nil
    }

    public static func parse(_ data: Data, now: Date = Date()) throws -> RuleFileImport.Result {
        guard data.count <= RuleFileImport.maxBytes else { throw RuleFileImport.ImportError.tooLarge }
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        else { throw RuleFileImport.ImportError.unreadable }
        let entries = root.keys.sorted().flatMap { root[$0] as? [[String: Any]] ?? [] }

        let group = RuleGroup(name: "LuLu rules", color: .purple)
        var rules: [Rule] = []
        var warnings: [String] = []
        var skipped = 0
        var madeByLuLu = 0
        for raw in entries {
            let name = (raw["name"] as? String) ?? (raw["path"] as? String) ?? "?"
            func skip(_ why: String) {
                skipped += 1
                warnings.append("\(name): \(why): skipped")
            }
            let action: RuleAction
            switch number(raw["action"]) {
            case 0: action = .deny
            case 1: action = .allow
            default: skip("unknown action"); continue
            }
            if action == .allow, number(raw["type"]) != userMade { madeByLuLu += 1; continue }

            var lifetime = RuleLifetime.forever
            if let text = raw["expiration"] as? String {
                guard let end = date(text) else { skip("unreadable expiration"); continue }
                guard end > now else { skip("expired"); continue }
                lifetime = .until(end)
            }
            guard let path = raw["path"] as? String, !path.isEmpty else { skip("no program path"); continue }
            let app: AppMatcher
            if path == "*" {
                app = .any
            } else if !path.hasPrefix("/") || path.contains("*") {
                skip("a rule for a folder has no eNGF counterpart"); continue
            } else {
                app = .app(reference(name: name, path: path, signing: raw["csInfo"] as? [String: Any], action: action))
            }
            guard let server = server(raw, action: action) else { skip("this address pattern has no eNGF counterpart"); continue }
            let port = (raw["endpointPort"] as? String) ?? "*"
            guard let ports = RuleFileImport.portMatchers(["ports": port == "*" ? "any" : port],
                                                          warnings: &warnings, where_: name) else { skipped += 1; continue }
            guard rules.count + ports.count <= RuleFileImport.maxRules else { skip("past the import limit"); continue }
            for port in ports {
                rules.append(Rule(action: action,
                                  condition: RuleCondition(app: app, server: server, port: port, transport: .any,
                                                           direction: .outgoing, interface: .any, geo: .any),
                                  isEnabled: number(raw["isDisabled"]) != 1, lifetime: lifetime, groupID: group.id))
            }
        }
        if madeByLuLu > 0 {
            skipped += madeByLuLu
            warnings.insert("\(madeByLuLu) Allow rules that LuLu made on its own were left out", at: 0)
        }
        guard !rules.isEmpty else { throw RuleFileImport.ImportError.noRules }
        return RuleFileImport.Result(group: group, rules: rules, blocklists: [], warnings: warnings, skippedRules: skipped)
    }

    private static func number(_ value: Any?) -> Int? {
        (value as? NSNumber)?.intValue ?? (value as? String).flatMap(Int.init)
    }

    private static func date(_ text: String) -> Date? {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ssZ"
        return formatter.date(from: text)
    }

    private static func reference(name: String, path: String, signing: [String: Any]?, action: RuleAction) -> AppRef {
        let byPath = AppRef(name: name, path: path, identifyBy: .path)
        let sealed = ["/System/", "/usr/", "/bin/", "/sbin/"].contains { path.hasPrefix($0) } && !path.hasPrefix("/usr/local/")
        guard action == .allow, !sealed, let signing,
              let identifier = signing["signatureIdentifier"] as? String, DomainName.isValid(identifier) else { return byPath }
        switch number(signing["signatureSigner"]) {
        case appleSigned:
            return AppRef(name: name, bundleID: identifier, path: path, identifyBy: .signature)
        case developerID:
            guard let team = team(signing["signatureAuthorities"] as? [String]) else { return byPath }
            return AppRef(name: name, bundleID: identifier, teamID: team, path: path, identifyBy: .signature)
        default:
            return byPath
        }
    }

    private static func team(_ authorities: [String]?) -> String? {
        guard let leaf = authorities?.first, leaf.hasSuffix(")"), let open = leaf.lastIndex(of: "(") else { return nil }
        let team = leaf[leaf.index(after: open)...].dropLast()
        return team.count == 10 && team.allSatisfy { $0.isASCII && ($0.isUppercase || $0.isNumber) } ? String(team) : nil
    }

    private static func server(_ raw: [String: Any], action: RuleAction) -> ServerMatcher? {
        guard let address = raw["endpointAddr"] as? String else { return nil }
        if address == "*" { return .any }
        switch number(raw["isEndpointAddrRegex"]) ?? 0 {
        case 0:
            if let range = CIDR(address) { return .cidr(range) }
            let host = DomainName.normalize(address)
            return DomainName.isValid(host) ? .host(host) : nil
        case 2:
            return CIDR(address).map(ServerMatcher.cidr)
        case 3:
            guard action == .deny, address.hasPrefix("*.") else { return nil }
            let domain = DomainName.normalize(String(address.dropFirst(2)))
            return DomainName.isValid(domain) && domain.contains(".") ? .domain(domain) : nil
        default:
            return nil
        }
    }
}
