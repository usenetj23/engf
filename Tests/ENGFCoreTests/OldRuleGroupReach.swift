import Foundation
@testable import ENGFCore

enum OldRuleGroupReach {
    private static let essentialPrograms: Set<String> = [
        "mdnsresponder", "mdnsresponderhelper", "configd", "airportd", "wifid", "eapolclient", "networkserviceproxy", "symptomsd",
        "nesessionmanager", "neagent", "nehelper", "racoon", "pppd", "trustd", "trustdfilehelper", "ocspd", "timed",
        "softwareupdated", "softwareupdate", "mobileassetd", "nsurlsessiond", "captiveagent", "syspolicyd", "kernel", "kernel_task",
    ]
    private static let ownIdentifier = "io.github.usenetj23.engf"
    private static let largestShare = 1.0 / 3
    private static let largestShareOfIPv6 = 8 * pow(2, -16.0)

    static func isEssential(_ app: AppMatcher) -> Bool {
        guard case .app(let ref) = app else { return false }
        if let path = ref.path {
            guard SealedSystemPath.contains(path), let program = path.split(separator: "/").last else { return false }
            return essentialPrograms.contains(program.lowercased())
        }
        guard let identifier = ref.bundleID?.lowercased(), identifier.hasPrefix("com.apple."), let last = identifier.split(separator: ".").last else { return false }
        return essentialPrograms.contains(String(last))
    }

    static func isOwn(_ app: AppMatcher) -> Bool {
        guard case .app(let ref) = app else { return false }
        let isOurs = { (name: String) in name == ownIdentifier || name.hasPrefix(ownIdentifier + ".") }
        if let identifier = ref.bundleID?.lowercased(), isOurs(identifier) { return true }
        guard let path = ref.path else { return false }
        let parts = (path as NSString).standardizingPath.lowercased().split(separator: "/").map(String.init)
        if parts.starts(with: ["applications", "engf.app"]) { return true }
        return parts.starts(with: ["library", "systemextensions"]) && parts.dropFirst(2).contains(where: isOurs)
    }

    static func isTooBroad(_ condition: RuleCondition) -> Bool {
        if isOwn(condition.app) { return true }
        guard condition.app == .any || isEssential(condition.app) else { return false }
        return switch condition.server {
        case .any, .network: true
        case .domain(let name): !name.contains(".") || CIDR(name).map(isTooBroad) ?? false
        case .host(let name): CIDR(name).map(isTooBroad) ?? false
        case .cidr(let range): isTooBroad(range)
        default: false
        }
    }

    static func isTooBroad(_ entry: BlocklistEntry) -> Bool {
        switch entry.kind {
        case .cidr, .ip: CIDR(entry.value).map(isTooBroad) ?? true
        case .url: URL(string: entry.value)?.host().flatMap { CIDR($0) }.map(isTooBroad) ?? false
        case .host, .domain: false
        }
    }

    private static let localRanges = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
                                      "224.0.0.0/4", "255.255.255.255", "::1", "fe80::/10", "fc00::/7", "ff00::/8"].compactMap { CIDR($0) }

    private static func isTooBroad(_ range: CIDR) -> Bool {
        let range = range.servedRange
        let isIPv4 = range.network.bytes.count == 4
        return range.prefixLength < (isIPv4 ? 8 : 16)
            || localRanges.contains { $0.contains(range.network) || range.contains($0.network) }
    }

    static func limitedProgram(_ condition: RuleCondition) -> AppMatcher? {
        condition.app == .any || isEssential(condition.app) ? condition.app : nil
    }

    static func cidrRanges(of entries: some Sequence<BlocklistEntry>) -> [CIDR] {
        entries.filter { $0.kind == .cidr }.compactMap { CIDR($0.value) }
    }

    static func coverTooMuch(_ ranges: some Sequence<CIDR>) -> Bool {
        var share = (v4: 0.0, v6: 0.0)
        var last: CIDR?
        let served: [CIDR] = ranges.map(\.servedRange)
        for range in served.sorted(by: { $0.network.bytes == $1.network.bytes ? $0.prefixLength < $1.prefixLength
            : $0.network.bytes.count == $1.network.bytes.count ? $0.network.bytes.lexicographicallyPrecedes($1.network.bytes)
            : $0.network.bytes.count < $1.network.bytes.count }) {
            if let last, last.network.bytes.count == range.network.bytes.count, last.contains(range.network) { continue }
            last = range
            let part = pow(2, -Double(range.prefixLength))
            if range.network.bytes.count == 4 { share.v4 += part } else { share.v6 += part }
        }
        return share.v4 > largestShare || share.v6 > largestShareOfIPv6
    }
}

private extension CIDR {
    var servedRange: CIDR {
        guard !network.isIPv4, let nat64 = CIDR("64:ff9b::/96") else { return self }
        if prefixLength <= nat64.prefixLength, contains(nat64.network) { return CIDR("0.0.0.0/0") ?? self }
        guard prefixLength > nat64.prefixLength, nat64.contains(network) else { return self }
        let server = network.bytes.suffix(4).map(String.init).joined(separator: ".")
        return CIDR("\(server)/\(prefixLength - 96)") ?? self
    }
}
