import Foundation
import Testing
@testable import ENGFCore

@Suite("Registrable domains in the library") struct RegistrableDomainTests {
    @Test func theSameAsInSwiftForEveryRuleOfTheBundledList() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Resources/Domains/public_suffix_list.dat")
        let text = try String(contentsOf: url, encoding: .utf8)
        let list = PublicSuffixList(text: text), reference = ReferenceSuffixList(text: text), none = PublicSuffixList(text: "")
        #expect(list.count == reference.count && none.isEmpty)
        var hosts = ["localhost", "a.b.unlisted", "1.2.3.4", "1.2.3", "1.2.3.4.5", "300.1.1.1", "::1", "fe80::1%en0", "s3.amazonaws.com", "x.s3.amazonaws.com", "a.b.c.gov.pl", "com"]
        for name in reference.names { hosts += [name, "a." + name, "a.b." + name, "x.a.b." + name] }
        var different: [String] = []
        for host in hosts {
            if host.contains(":") == false, list.registrableDomain(of: host) != reference.registrableDomain(of: host) { different.append(host) }
            if list.registrable(host, byListAlone: false) != reference.baseDomain(of: host) { different.append("base " + host) }
            if none.registrable(host, byListAlone: false) != (IPAddress(host) == nil ? ReferenceSuffixList.approximateBaseDomain(of: host) : host) { different.append("built in " + host) }
        }
        #expect(hosts.count > 40_000)
        #expect(different.isEmpty, "\(different.prefix(10))")
    }

    @Test func aNameWithAnEmptyLabelStaysWhole() {
        #expect(DomainName.baseDomain(of: "a..b.example.com") == "a..b.example.com")
        #expect(DomainName.baseDomain(of: "") == "")
    }
}

private struct ReferenceSuffixList {
    private var exact: Set<String> = []
    private var wildcards: Set<String> = []
    private var exceptions: Set<String> = []

    var count: Int { exact.count + wildcards.count + exceptions.count }
    var isEmpty: Bool { count == 0 }

    init(text: String) {
        for line in text.split(whereSeparator: \.isNewline) {
            guard let token = line.split(whereSeparator: \.isWhitespace).first, !token.hasPrefix("//") else { continue }
            var rule = String(token).lowercased()
            let isException = rule.hasPrefix("!"), isWildcard = rule.hasPrefix("*.")
            if isException { rule.removeFirst() } else if isWildcard { rule.removeFirst(2) }
            if !rule.utf8.allSatisfy({ $0 < 0x80 }) {
                var components = URLComponents()
                components.host = rule
                guard let ascii = components.encodedHost?.lowercased(), ascii.utf8.allSatisfy({ $0 < 0x80 }) else { continue }
                rule = ascii
            }
            guard !rule.isEmpty, !rule.contains("*") else { continue }
            if isException { exceptions.insert(rule) } else if isWildcard { wildcards.insert(rule) } else { exact.insert(rule) }
        }
    }

    private func suffixLength(_ labels: [Substring]) -> Int {
        for i in labels.indices {
            let candidate = labels[i...].joined(separator: ".")
            if exceptions.contains(candidate) { return labels.count - i - 1 }
            if exact.contains(candidate) { return labels.count - i }
            if i + 1 < labels.count, wildcards.contains(labels[(i + 1)...].joined(separator: ".")) { return labels.count - i }
        }
        return 1
    }

    func registrableDomain(of host: String) -> String {
        let labels = host.split(separator: ".")
        guard labels.count > 1 else { return host }
        let take = min(labels.count, suffixLength(labels) + 1)
        return labels.suffix(take).joined(separator: ".")
    }

    var names: Set<String> { exact.union(wildcards).union(exceptions) }

    func baseDomain(of h: String) -> String {
        if IPAddress(h) != nil { return h }
        let approximate = Self.approximateBaseDomain(of: h), listed = registrableDomain(of: h)
        return listed.utf8.count > approximate.utf8.count ? listed : approximate
    }

    private static let twoLabelSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "ne.jp",
        "com.br", "com.cn", "com.hk", "com.sg", "com.tw", "co.in", "co.kr", "co.za", "com.mx", "com.vn",
    ]

    private static let countrySecondLevels: Set<String> = [
        "co", "com", "net", "org", "gov", "edu", "ac", "mil", "or", "ne", "go", "gob", "nom", "sch", "info", "biz", "web", "int", "ltd", "plc", "me",
    ]

    private static let sharedSuffixes: Set<String> = [
        "github.io", "githubusercontent.com", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "web.app", "firebaseapp.com",
        "appspot.com", "run.app", "cloudfunctions.net", "netlify.app", "vercel.app", "herokuapp.com", "onrender.com", "fly.dev",
        "amazonaws.com", "cloudfront.net", "elasticbeanstalk.com", "awsapprunner.com", "azurewebsites.net", "azureedge.net",
        "windows.net", "cloudapp.net", "azure.com", "trafficmanager.net", "digitaloceanspaces.com", "ondigitalocean.app",
        "backblazeb2.com", "wasabisys.com", "blogspot.com", "wordpress.com", "tumblr.com", "wixsite.com", "weebly.com",
        "myshopify.com", "glitch.me", "repl.co", "replit.dev", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
        "duckdns.org", "dyndns.org", "no-ip.org", "ddns.net", "hopto.org", "akamaihd.net", "akamaized.net", "fastly.net",
        "edgesuite.net", "edgekey.net", "b-cdn.net", "supabase.co", "translate.goog", "googleusercontent.com",
    ]

    static func approximateBaseDomain(of h: String) -> String {
        let labels = h.split(separator: ".").map(String.init)
        guard labels.count > 2 else { return h }
        for n in stride(from: min(labels.count, 3), through: 2, by: -1) where sharedSuffixes.contains(labels.suffix(n).joined(separator: ".")) {
            return labels.count > n + 1 ? h : labels.suffix(min(labels.count, n + 1)).joined(separator: ".")
        }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        let countrySuffix = labels[labels.count - 1].count == 2 && countrySecondLevels.contains(labels[labels.count - 2])
        let take = twoLabelSuffixes.contains(lastTwo) || countrySuffix ? 3 : 2
        return labels.suffix(take).joined(separator: ".")
    }
}
