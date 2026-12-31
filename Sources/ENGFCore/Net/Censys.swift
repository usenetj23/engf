import Foundation

public struct CensysReport: Sendable, Hashable {
    public struct Service: Sendable, Hashable {
        public var port: Int
        public var protocolName: String
        public var transport: String
    }

    public var ip: String
    public var found: Bool
    public var services: [Service] = []
    public var asn: Int?
    public var network: String?
    public var asName: String?
    public var country: String?
    public var city: String?
    public var labels: [String] = []
    public var hostnames: [String] = []
    public var threats: [String] = []
    public var vulnerabilities: [String] = []

    public init(ip: String, found: Bool) { self.ip = ip; self.found = found }

    public var pageURL: URL? { URL(string: "https://platform.censys.io/hosts/\(ip)") }

    public var summary: String {
        guard found else { return "Censys has no record of \(ip)." }
        var lines = ["Censys, \(ip):"]
        if !services.isEmpty {
            lines.append("Services seen: " + services.map { "\($0.port) \($0.protocolName)" }.joined(separator: ", "))
        }
        if let asName { lines.append("Network: \(asName)" + (asn.map { ", AS\($0)" } ?? "")) }
        if let country { lines.append("Location: " + [city, country].compactMap { $0 }.joined(separator: ", ")) }
        if !hostnames.isEmpty { lines.append("Host names: \(hostnames.joined(separator: ", "))") }
        if !labels.isEmpty { lines.append("Labels: \(labels.joined(separator: ", "))") }
        if !threats.isEmpty { lines.append("Threats: \(threats.joined(separator: ", "))") }
        if !vulnerabilities.isEmpty { lines.append("Known vulnerabilities: \(vulnerabilities.joined(separator: ", "))") }
        return lines.joined(separator: "\n")
    }
}

extension ThreatIntelFetcher {
    public func censys(ip: String, token: String, organizationID: String = "") async throws -> CensysReport {
        guard !token.isEmpty else { throw VirusTotalFailure(message: tr("No Censys access token configured")) }
        guard let ip = Self.shareable(ip) else { throw VirusTotalFailure(message: tr("Local addresses are never sent to a provider")) }
        var components = URLComponents(string: "https://api.platform.censys.io/v3/global/asset/host/\(ip)")
        let organization = organizationID.trimmingCharacters(in: .whitespaces)
        if !organization.isEmpty { components?.queryItems = [URLQueryItem(name: "organization_id", value: organization)] }
        guard let url = components?.url else { throw VirusTotalFailure(message: tr("Not a valid address")) }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
            if (response as? HTTPURLResponse)?.statusCode == 404 { return CensysReport(ip: ip, found: false) }
            try Self.ok(response, data: data)
            guard let report = Self.censysReport(data, ip: ip) else { throw Self.unreadable() }
            return report
        } catch let error as ProviderError {
            throw VirusTotalFailure(message: shown(error.message))
        }
    }

    static func censysReport(_ data: Data, ip: String) -> CensysReport? {
        ForeignAnswer.censys.read(data) { r in
            var report = CensysReport(ip: ip, found: true)
            let services = r.list { r -> CensysReport.Service? in
                guard let port = r.whole(), let name = r.text(), let transport = r.text() else { return nil }
                return .init(port: port, protocolName: name, transport: transport)
            }
            guard let services, let threats = r.texts(), let flaws = r.texts(), let asn = r.optionalWhole(), let asName = r.optionalText(),
                  let network = r.optionalText(), let country = r.optionalText(), let city = r.optionalText(), let labels = r.texts(),
                  let hostnames = r.texts() else { return nil }
            (report.services, report.threats, report.vulnerabilities, report.labels, report.hostnames) = (services, threats, flaws, labels, hostnames)
            (report.asn, report.asName, report.network, report.country, report.city) = (asn, asName, network, country, city)
            return report
        }
    }
}
