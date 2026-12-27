import Foundation

public struct ShodanReport: Sendable, Hashable {
    public var ip: String
    public var found: Bool
    public var ports: [Int] = []
    public var organization: String?
    public var isp: String?
    public var asn: String?
    public var country: String?
    public var city: String?
    public var hostnames: [String] = []
    public var tags: [String] = []
    public var vulnerabilities: [String] = []
    public var products: [String] = []
    public var lastUpdate: String?
    public var isInternetDB = false

    public init(ip: String, found: Bool) { self.ip = ip; self.found = found }

    public var pageURL: URL? { URL(string: "https://www.shodan.io/host/\(ip)") }

    public var summary: String {
        guard found else { return "Shodan has no record of \(ip)." }
        var lines = [isInternetDB ? "Shodan InternetDB, \(ip):" : "Shodan, \(ip):"]
        if !ports.isEmpty { lines.append("Open ports seen: \(ports.map(String.init).joined(separator: ", "))") }
        if let organization { lines.append("Organization: \(organization)") }
        if let isp, isp != organization { lines.append("ISP: \(isp)") }
        if let asn { lines.append("ASN: \(asn)") }
        if !hostnames.isEmpty { lines.append("Host names: \(hostnames.joined(separator: ", "))") }
        if !products.isEmpty { lines.append("Software: \(products.joined(separator: ", "))") }
        if !tags.isEmpty { lines.append("Tags: \(tags.joined(separator: ", "))") }
        if !vulnerabilities.isEmpty { lines.append("Known vulnerabilities: \(vulnerabilities.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    public func shodan(ip: String, apiKey: String) async throws -> ShodanReport {
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: "No Shodan API key configured") }
        guard Self.isShareable(ip) else { throw VirusTotalFailure(message: "Local addresses are never sent to a provider") }
        var components = URLComponents(string: "https://api.shodan.io/shodan/host/\(ip)")
        components?.queryItems = [URLQueryItem(name: "key", value: apiKey)]
        guard let url = components?.url else { throw VirusTotalFailure(message: "Not a valid address") }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
            let status = (response as? HTTPURLResponse)?.statusCode
            if status == 404 { return ShodanReport(ip: ip, found: false) }
            if status == 403 {
                if let report = try? await internetDB(ip: ip) { return report }
                throw VirusTotalFailure(message: Self.shodanRefusal(data, apiKey: apiKey))
            }
            try Self.ok(response, data: data)
            guard let report = Self.shodanReport(data, ip: ip) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: error.message)
        }
    }

    func internetDB(ip: String) async throws -> ShodanReport {
        guard Self.isShareable(ip), let url = URL(string: "https://internetdb.shodan.io/\(ip)") else {
            throw VirusTotalFailure(message: "Not a public address")
        }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        var empty = ShodanReport(ip: ip, found: false)
        empty.isInternetDB = true
        if (response as? HTTPURLResponse)?.statusCode == 404 { return empty }
        try Self.ok(response, data: data)
        guard let report = Self.internetDBReport(data, ip: ip) else { throw Self.unreadable() }
        return report
    }

    static func internetDBReport(_ data: Data, ip: String) -> ShodanReport? {
        guard data.count <= 1_000_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let ports = root["ports"] as? [Int] else { return nil }
        func texts(_ key: String, _ count: Int, _ length: Int) -> [String] {
            ((root[key] as? [String]) ?? []).prefix(count).map { String($0.prefix(length)) }
        }
        var report = ShodanReport(ip: ip, found: true)
        report.isInternetDB = true
        report.ports = Array(ports.sorted().prefix(60))
        report.hostnames = texts("hostnames", 8, 100)
        report.tags = texts("tags", 10, 40)
        report.vulnerabilities = texts("vulns", 20, 40).filter { $0.hasPrefix("CVE-") }.sorted()
        report.products = texts("cpes", 10, 60)
        return report
    }

    static func shodanRefusal(_ data: Data, apiKey: String) -> String {
        let root = data.count <= 20_000 ? (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] : nil
        let said = (root?["error"] as? String ?? "").replacingOccurrences(of: apiKey, with: "…")
        let clean = String(said.components(separatedBy: .controlCharacters).joined(separator: " ").prefix(160))
        return clean.isEmpty ? "Shodan refused this lookup (HTTP 403)" : "Shodan refused this lookup: \(clean)"
    }

    static func shodanReport(_ data: Data, ip: String) -> ShodanReport? {
        guard data.count <= 4_000_000, let root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              root["ip_str"] != nil || root["ports"] != nil else { return nil }
        var report = ShodanReport(ip: ip, found: true)
        report.ports = ((root["ports"] as? [Int]) ?? []).sorted().prefix(60).map { $0 }
        report.organization = (root["org"] as? String).map { String($0.prefix(80)) }
        report.isp = (root["isp"] as? String).map { String($0.prefix(80)) }
        report.asn = root["asn"] as? String
        report.country = root["country_name"] as? String
        report.city = root["city"] as? String
        report.hostnames = ((root["hostnames"] as? [String]) ?? []).prefix(8).map { String($0.prefix(100)) }
        report.tags = ((root["tags"] as? [String]) ?? []).prefix(10).map { String($0.prefix(40)) }
        report.lastUpdate = root["last_update"] as? String
        var cves = Set<String>()
        if let list = root["vulns"] as? [String] { cves.formUnion(list) }
        var products: [String] = []
        for banner in (root["data"] as? [[String: Any]]) ?? [] {
            if let vulns = banner["vulns"] as? [String: Any] { cves.formUnion(vulns.keys) }
            if let product = banner["product"] as? String {
                let text = [product, banner["version"] as? String].compactMap { $0 }.joined(separator: " ")
                let clean = String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(60))
                if !clean.isEmpty, !products.contains(clean) { products.append(clean) }
            }
        }
        report.vulnerabilities = cves.filter { $0.hasPrefix("CVE-") || $0.hasPrefix("!CVE-") }.sorted().prefix(20).map { $0 }
        report.products = Array(products.prefix(10))
        return report
    }
}
