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
        guard !apiKey.isEmpty else { throw VirusTotalFailure(message: tr("No Shodan API key configured")) }
        guard let ip = Self.shareable(ip) else { throw VirusTotalFailure(message: tr("Local addresses are never sent to a provider")) }
        var components = URLComponents(string: "https://api.shodan.io/shodan/host/\(ip)")
        components?.queryItems = [URLQueryItem(name: "key", value: apiKey)]
        guard let url = components?.url else { throw VirusTotalFailure(message: tr("Not a valid address")) }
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
            throw VirusTotalFailure(message: shown(error.message))
        }
    }

    func internetDB(ip: String) async throws -> ShodanReport {
        guard let ip = Self.shareable(ip), let url = URL(string: "https://internetdb.shodan.io/\(ip)") else {
            throw VirusTotalFailure(message: tr("Not a public address"))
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
        ForeignAnswer.internetDB.read(data) { r in
            var report = ShodanReport(ip: ip, found: true)
            guard let ports = r.list({ $0.whole() }), let hostnames = r.texts(), let tags = r.texts(), let flaws = r.texts(), let products = r.texts()
            else { return nil }
            report.isInternetDB = true
            (report.ports, report.hostnames, report.tags, report.vulnerabilities, report.products) = (ports, hostnames, tags, flaws, products)
            return report
        }
    }

    static func shodanRefusal(_ data: Data, apiKey: String) -> String {
        guard let said = ForeignAnswer.shodanRefusal.read(data, about: apiKey, { $0.text() }) else { return tr("Shodan refused this lookup (HTTP 403)") }
        return tr("Shodan refused this lookup: \(said)")
    }

    static func shodanReport(_ data: Data, ip: String) -> ShodanReport? {
        ForeignAnswer.shodan.read(data) { r in
            var report = ShodanReport(ip: ip, found: true)
            guard let ports = r.list({ $0.whole() }), let organization = r.optionalText(), let isp = r.optionalText(), let asn = r.optionalText(),
                  let country = r.optionalText(), let city = r.optionalText(), let updated = r.optionalText(), let hostnames = r.texts(),
                  let tags = r.texts(), let flaws = r.texts(), let products = r.texts() else { return nil }
            (report.ports, report.organization, report.isp, report.asn) = (ports, organization, isp, asn)
            (report.country, report.city, report.lastUpdate) = (country, city, updated)
            (report.hostnames, report.tags, report.vulnerabilities, report.products) = (hostnames, tags, flaws, products)
            return report
        }
    }
}
