import ENGFRust

public enum DomainName {
    public static func normalize(_ host: String) -> String {
        let ascii = host.utf8
        let isPlain = ascii.last != UInt8(ascii: ".") && ascii.allSatisfy { (0x21...0x7e).contains($0) && !(0x41...0x5a).contains($0) }
        if isPlain { return host }
        let lowered = host.trimmingCharacters(in: .whitespaces).lowercased()
        return lowered.hasSuffix(".") ? String(lowered.dropLast()) : lowered
    }

    public static func matches(host: String, domain: String) -> Bool {
        let host = normalize(host), domain = normalize(domain)
        if domain.isEmpty { return false }
        return host == domain || host.hasSuffix("." + domain)
    }

    public static func labelCount(_ domain: String) -> Int {
        normalize(domain).split(separator: ".").count
    }

    public static func baseDomain(of host: String) -> String {
        installedList.withLock { $0 }.registrable(normalize(host), byListAlone: false)
    }

    public static func parents(of host: String) -> [String] {
        let labels = normalize(host).split(separator: ".")
        guard labels.count > 2 else { return [] }
        return (1...(labels.count - 2)).map { labels[$0...].joined(separator: ".") }
    }

    public static func isValid(_ name: String) -> Bool {
        var name = normalize(name)
        return name.withUTF8 { engf_host_name_is_valid($0.baseAddress, $0.count) }
    }

    public static func isShareable(_ name: String) -> Bool {
        var name = name
        return name.withUTF8 { engf_host_name_is_shareable($0.baseAddress, $0.count) }
    }
}
