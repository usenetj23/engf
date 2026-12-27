import Foundation

public enum RuleFileImport {

    public struct ListBlocklist: Sendable {
        public var name: String
        public var entries: BlocklistEntries
        public var skippedLines: Int
        public var isEnabled = true
        public var isWhole = true
    }

    public struct Result: Sendable {
        public var group: RuleGroup
        public var rules: [Rule]
        public var blocklists: [ListBlocklist]
        public var warnings: [String]
        public var skippedRules: Int
    }

    public static let maxBytes = 64 * 1024 * 1024
    public static let maxRules = 50_000

    public enum ImportError: LocalizedError {
        case tooLarge
        case unreadable
        case noRules

        public var errorDescription: String? {
            switch self {
            case .tooLarge: "The file is larger than 64 MB."
            case .unreadable: "The file is not a valid JSON rule file."
            case .noRules: "The file contains no rules."
            }
        }
    }

    public static func looksLikeRuleFile(_ data: Data) -> Bool {
        if LuLuImport.looksLikeExport(data) { return true }
        guard data.count <= maxBytes,
              let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              root["version"] == nil else { return false }
        if deniedKeys.contains(where: { root[$0] != nil }) { return true }
        guard let rules = root["rules"] as? [[String: Any]], !rules.isEmpty
        else { return false }
        return rules.contains { $0["action"] is String }
    }

    public static func parse(_ data: Data) throws -> Result {
        if LuLuImport.looksLikeExport(data) { return try LuLuImport.parse(data) }
        guard data.count <= maxBytes else { throw ImportError.tooLarge }
        guard let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { throw ImportError.unreadable }
        let denies = deniedKeys.contains { root[$0] != nil }
        guard let rawRules = root["rules"] as? [[String: Any]] ?? (denies && root["rules"] == nil ? [] : nil) else { throw ImportError.unreadable }
        guard denies || !rawRules.isEmpty else { throw ImportError.noRules }

        var warnings: [String] = []
        var rules: [Rule] = []
        var blocklists: [ListBlocklist] = []
        var skipped = 0
        let group = RuleGroup(name: groupName(root), color: .purple)
        if denies {
            let (list, listWarnings) = deniedRemotes(root, groupName: group.name)
            warnings += listWarnings
            if !list.entries.isEmpty { blocklists.append(list) }
        }

        for (index, raw) in rawRules.enumerated() {
            let where_ = "Rule \(index + 1)"
            guard let actionRaw = raw["action"] as? String, let action = RuleAction(rawValue: actionRaw) else {
                skipped += 1
                warnings.append("\(where_): unknown action: skipped")
                continue
            }
            if let bad = ["process", "via", "remote", "protocol"].first(where: { raw[$0] != nil && raw[$0] as? String == nil }) {
                skipped += 1
                warnings.append("\(where_): unreadable \(bad) value: skipped (not widened to any)")
                continue
            }
            let isEnabled = (raw["disabled"] as? Bool) != true
            let isPriority: Bool
            if let flag = raw["priority"] as? Bool {
                isPriority = flag
            } else if let text = raw["priority"] as? String {
                let value = text.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                isPriority = value == "override"
                if !isPriority && !value.isEmpty && value != "normal" && value != "none" {
                    warnings.append("\(where_): unknown priority value '\(text)': treated as normal")
                }
            } else {
                isPriority = false
            }

            let process = (raw["process"] as? String).flatMap { $0 == "any" ? nil : $0 }
            let helper = (raw["via"] as? String).flatMap { $0 == process ? nil : $0 }
            var appMatcher: AppMatcher = .any
            var startedBy: AppRef?
            if let connecting = helper ?? process {
                guard let ref = appRef(from: connecting, warnings: &warnings, where_: where_) else {
                    skipped += 1
                    continue
                }
                appMatcher = .app(ref)
            }
            if helper != nil, let process {
                guard let ref = appRef(from: process, warnings: &warnings, where_: where_) else {
                    skipped += 1
                    continue
                }
                startedBy = ref
            }

            let remote = raw["remote"] as? String
            if remote == "list" {
                guard action == .deny else {
                    skipped += 1
                    warnings.append("\(where_): allow/ask list rules have no blocklist counterpart: skipped")
                    continue
                }
                var (list, listWarnings) = listBlocklist(raw, index: index, groupName: group.name)
                list.isEnabled = isEnabled
                list.isWhole = appMatcher == .any && ["ports", "protocol"].allSatisfy { raw[$0] == nil || raw[$0] as? String == "any" }
                    && (raw["direction"] == nil || raw["direction"] as? String == "outgoing")
                warnings.append(contentsOf: listWarnings)
                blocklists.append(list)
                continue
            }

            let servers = expandServers(raw, remote: remote, warnings: &warnings, where_: where_)
            guard let servers else {
                skipped += 1
                continue
            }

            guard let ports = portMatchers(raw, warnings: &warnings, where_: where_) else {
                skipped += 1
                continue
            }
            guard rules.count + servers.count * ports.count <= maxRules else {
                skipped += 1
                warnings.append("\(where_): expands to \(servers.count * ports.count) rules, past the import limit of \(maxRules): skipped")
                continue
            }
            let transport: TransportMatcher
            if let p = raw["protocol"] as? String {
                guard let t = TransportMatcher(rawValue: p) else {
                    skipped += 1
                    warnings.append("\(where_): unknown protocol '\(p)': skipped (not widened to any)")
                    continue
                }
                transport = t
            } else {
                transport = .any
            }
            let direction: DirectionMatcher = {
                guard let d = raw["direction"] as? String else { return .outgoing }
                guard let dm = DirectionMatcher(rawValue: d) else {
                    warnings.append("\(where_): unknown direction '\(d)': treated as outgoing")
                    return .outgoing
                }
                return dm
            }()

            for server in servers {
                for port in ports {
                    rules.append(Rule(
                        action: action,
                        condition: RuleCondition(
                            app: appMatcher, server: server, port: port, transport: transport,
                            direction: direction, interface: .any, geo: .any, via: startedBy),
                        isEnabled: isEnabled,
                        groupID: group.id,
                        isPriority: isPriority))
                }
            }
        }

        guard !rules.isEmpty || !blocklists.isEmpty else { throw ImportError.noRules }
        return Result(group: group, rules: rules, blocklists: blocklists,
                      warnings: warnings, skippedRules: skipped)
    }

    private static func groupName(_ root: [String: Any]) -> String {
        let name = (root["name"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return name.isEmpty ? "Imported rules" : name
    }


    private static func appRef(from reference: String, warnings: inout [String], where_: String) -> AppRef? {
        if reference.hasPrefix("identifier.") {
            let body = reference.dropFirst("identifier.".count)
            guard let slash = body.firstIndex(of: "/") else {
                warnings.append("\(where_): team-only identifier '\(reference)': skipped")
                return nil
            }
            let team = String(body[..<slash])
            let bundle = String(body[body.index(after: slash)...])
            guard !bundle.isEmpty, DomainName.isValid(bundle) else {
                warnings.append("\(where_): invalid bundle id '\(bundle)': skipped")
                return nil
            }
            return AppRef(name: bundle, bundleID: bundle,
                          teamID: team == "APPLE" ? nil : team, identifyBy: .signature)
        }
        if reference.hasPrefix("appGroup.") {
            warnings.append("\(where_): app group '\(reference)' has no eNGF counterpart: skipped (not widened to any)")
            return nil
        }
        let path: String
        if reference.hasPrefix("path.") { path = String(reference.dropFirst("path.".count)) }
        else if reference.hasPrefix("/") { path = reference }
        else {
            warnings.append("\(where_): unknown process reference '\(reference)': skipped")
            return nil
        }
        if path.contains("*") {
            warnings.append("\(where_): wildcard path '\(path)' kept as-is (review it, it will not match)")
        }
        let name = (path.hasSuffix(".app") ? String(path.dropLast(4)) : path).split(separator: "/").last.map(String.init) ?? path
        return AppRef(name: name, path: path, identifyBy: .path)
    }


    private static func serverMatchers(_ raw: [String: Any], remote: String?,
                                       warnings: inout [String], where_: String) -> [ServerMatcher]? {
        switch remote {
        case "list":
            return []
        case "bpf":
            warnings.append("\(where_): BPF device access has no eNGF counterpart: skipped")
            return nil
        case "any", .none:
            return [.any]
        case "local-net":
            return [.network(.localNetwork)]
        default:
            warnings.append("\(where_): unknown remote '\(remote ?? "?")': skipped")
            return nil
        }
    }

    static func expandServers(_ raw: [String: Any], remote: String?,
                              warnings: inout [String], where_: String) -> [ServerMatcher]? {
        if let value = raw["remote-domains"] {
            var out: [ServerMatcher] = []
            for d in stringList(value) {
                let bare = d.hasPrefix("*.") ? String(d.dropFirst(2)) : d
                let n = DomainName.normalize(bare)
                guard DomainName.isValid(n) else { warnings.append("\(where_): invalid domain '\(d)': skipped"); continue }
                out.append(.domain(n))
            }
            return out.isEmpty ? nil : out
        }
        if let value = raw["remote-hosts"] {
            var out: [ServerMatcher] = []
            for h in stringList(value) {
                let n = DomainName.normalize(h)
                guard DomainName.isValid(n) else { warnings.append("\(where_): invalid host '\(h)': skipped"); continue }
                out.append(.host(n))
            }
            return out.isEmpty ? nil : out
        }
        if let value = raw["remote-addresses"] {
            var out: [ServerMatcher] = []
            for a in stringList(value) {
                for cidr in cidrs(fromAddressList: a, warnings: &warnings, where_: where_) {
                    out.append(.cidr(cidr))
                }
            }
            return out.isEmpty ? nil : out
        }
        return serverMatchers(raw, remote: remote, warnings: &warnings, where_: where_)
    }

    private static func stringList(_ value: Any) -> [String] {
        if let list = value as? [String] { return list }
        if let single = value as? String { return [single] }
        return []
    }

    private static func cidrs(fromAddressList element: String, warnings: inout [String], where_: String) -> [CIDR] {
        var out: [CIDR] = []
        for part in element.split(separator: ",") {
            let token = part.trimmingCharacters(in: .whitespaces)
            guard !token.isEmpty else { continue }
            if token.contains("*") {
                let octets = token.split(separator: ".", omittingEmptySubsequences: false)
                guard octets.count == 4, let firstStar = octets.firstIndex(where: { $0 == "*" }) else {
                    warnings.append("\(where_): unsupported wildcard address '\(token)': skipped")
                    continue
                }
                let head = octets.prefix(firstStar).joined(separator: ".")
                let tail = Array(repeating: "0", count: 4 - firstStar).joined(separator: ".")
                let network = head.isEmpty ? tail : head + "." + tail
                if let cidr = CIDR("\(network)/\(firstStar * 8)") { out.append(cidr) }
                else { warnings.append("\(where_): invalid wildcard address '\(token)': skipped") }
                continue
            }
            if token.contains("-") {
                let ends = token.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard ends.count == 2, let lo = IPAddress(ends[0]), let hi = IPAddress(ends[1]),
                      lo.bytes.count == 4, hi.bytes.count == 4 else {
                    warnings.append("\(where_): unsupported address range '\(token)': skipped")
                    continue
                }
                let covering = cidrsCovering(lo: lo, hi: hi)
                if covering.isEmpty { warnings.append("\(where_): invalid address range '\(token)': skipped") }
                out.append(contentsOf: covering)
                continue
            }
            if let cidr = CIDR(token) { out.append(cidr); continue }
            warnings.append("\(where_): invalid address '\(token)': skipped")
        }
        return out
    }

    private static func cidrsCovering(lo: IPAddress, hi: IPAddress) -> [CIDR] {
        var start = lo.bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        let end = hi.bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard start <= end else { return [] }
        var out: [CIDR] = []
        while start <= end {
            var prefix = 32
            while prefix > 0 {
                let blockSize: UInt64 = 1 << (32 - prefix)
                if start % blockSize != 0 { break }
                if start + blockSize - 1 > end { break }
                prefix -= 1
            }
            prefix += 1
            let addr = (start >> (32 - prefix)) << (32 - prefix)
            let quad = [UInt8(truncatingIfNeeded: addr >> 24), UInt8(truncatingIfNeeded: addr >> 16),
                        UInt8(truncatingIfNeeded: addr >> 8), UInt8(truncatingIfNeeded: addr)]
                .map(String.init).joined(separator: ".")
            guard let network = CIDR("\(quad)/\(prefix)") else { break }
            out.append(network)
            start += (1 << (32 - prefix))
        }
        return out
    }


    static func portMatchers(_ raw: [String: Any], warnings: inout [String], where_: String) -> [PortMatcher]? {
        guard let value = raw["ports"] else { return [.any] }
        let ports: String
        if let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() {
            ports = number.stringValue
        } else if let text = value as? String {
            ports = text
        } else {
            warnings.append("\(where_): unreadable ports value: skipped")
            return nil
        }
        let trimmed = ports.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if trimmed.isEmpty || trimmed == "any" { return [.any] }
        var out: [PortMatcher] = []
        for part in ports.split(separator: ",") {
            let token = part.trimmingCharacters(in: .whitespaces)
            guard !token.isEmpty else { continue }
            if token.contains("-") {
                let ends = token.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard ends.count == 2,
                      let lo = UInt16(ends[0].trimmingCharacters(in: .whitespaces)),
                      let hi = UInt16(ends[1].trimmingCharacters(in: .whitespaces)),
                      lo > 0, lo <= hi else {
                    warnings.append("\(where_): invalid port range '\(token)': skipped")
                    continue
                }
                out.append(.range(lo, hi))
                continue
            }
            guard let port = UInt16(token), port > 0 else {
                warnings.append("\(where_): invalid port '\(token)': skipped")
                continue
            }
            out.append(.single(port))
        }
        guard !out.isEmpty else {
            warnings.append("\(where_): no usable port in '\(ports)': skipped")
            return nil
        }
        return out
    }


    private static let deniedKeys = ["denied-remote-domains", "denied-remote-hosts", "denied-remote-addresses"]

    private static func deniedRemotes(_ root: [String: Any], groupName: String) -> (ListBlocklist, [String]) {
        var warnings: [String] = []
        var entries: [BlocklistEntry] = []
        var seen = Set<String>()
        var skippedLines = 0
        func add(_ entry: BlocklistEntry?) {
            guard let entry else { skippedLines += 1; return }
            if seen.insert(entry.value).inserted { entries.append(entry) }
        }
        for domain in stringList(root[deniedKeys[0]] ?? []) {
            let name = DomainName.normalize(domain.hasPrefix("*.") ? String(domain.dropFirst(2)) : domain)
            add(BlocklistEntry("*." + name))
        }
        for host in stringList(root[deniedKeys[1]] ?? []) {
            let entry = BlocklistEntry(host)
            add(entry?.kind == .host ? entry : nil)
        }
        for address in stringList(root[deniedKeys[2]] ?? []) {
            for range in cidrs(fromAddressList: address, warnings: &warnings, where_: "Denied addresses") { add(BlocklistEntry(range.description)) }
        }
        if entries.count > BlocklistParser.maxEntries {
            warnings.append("The file denies more than \(BlocklistParser.maxEntries) servers; only the first \(BlocklistParser.maxEntries) were imported")
            entries.removeLast(entries.count - BlocklistParser.maxEntries)
        }
        return (ListBlocklist(name: "\(groupName) (denied servers)", entries: BlocklistEntries(entries), skippedLines: skippedLines), warnings)
    }

    private static func listBlocklist(_ raw: [String: Any], index: Int, groupName: String) -> (ListBlocklist, [String]) {
        var warnings: [String] = []
        let name = "\(groupName) (list \(index + 1))"
        var overLimit = false
        var entries: [BlocklistEntry] = []
        var seen = Set<String>()
        var skippedLines = 0
        func add(_ value: String, wildcard: Bool) {
            let v = value.trimmingCharacters(in: .whitespaces)
            guard !v.isEmpty else { return }
            let entry: BlocklistEntry?
            if wildcard {
                let d = DomainName.normalize(v)
                guard DomainName.isValid(d), d.contains(".") else { skippedLines += 1; return }
                entry = BlocklistEntry("*." + d)
            } else {
                entry = BlocklistEntry(v)
            }
            guard let entry, seen.insert(entry.value).inserted else { return }
            guard entries.count < BlocklistParser.maxEntries else { overLimit = true; return }
            entries.append(entry)
        }
        let container = (raw["remote-list"] as? [String: Any]) ?? raw
        if let hosts = container["hostNames"] as? [String] { for h in hosts { add(h, wildcard: false) } }
        if let domains = container["domainNames"] as? [String] { for d in domains { add(d, wildcard: true) } }
        if overLimit {
            warnings.append("Rule \(index + 1): the list holds more than \(BlocklistParser.maxEntries) entries; only the first \(BlocklistParser.maxEntries) were imported")
        }
        guard entries.isEmpty else {
            return (ListBlocklist(name: name, entries: BlocklistEntries(entries), skippedLines: skippedLines), warnings)
        }
        warnings.append("Rule \(index + 1): list rule produced no valid entries: skipped")
        return (ListBlocklist(name: name, entries: [], skippedLines: skippedLines), warnings)
    }
}