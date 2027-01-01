import Foundation

public struct PortIntel: Sendable, Codable, Hashable {
    public var port: UInt16
    public var date: String
    public var records: Int
    public var targets: Int
    public var sources: Int
    public var service: String?
    public var serviceName: String?

    public init(port: UInt16, date: String, records: Int, targets: Int, sources: Int, service: String?, serviceName: String?) {
        self.port = port; self.date = date; self.records = records; self.targets = targets; self.sources = sources
        self.service = service; self.serviceName = serviceName
    }
}

public enum SANSPorts {
    public static func url(for port: UInt16) -> URL? { URL(string: "https://isc.sans.edu/api/port/\(port)?json") }

    public static func parse(_ data: Data, port: UInt16) -> PortIntel? {
        ForeignAnswer.sans.read(data) { r in
            guard let date = r.text(), let records = r.whole(), let targets = r.whole(), let sources = r.whole(),
                  let service = r.optionalText(), let name = r.optionalText() else { return nil }
            return PortIntel(port: port, date: date, records: records, targets: targets, sources: sources, service: service, serviceName: name)
        }
    }

    public static func userAgent(projectURL: String?) -> String {
        guard let projectURL, let url = URL(string: projectURL), url.scheme == "https", url.host != nil else { return "eNGF port lookup" }
        return "eNGF port lookup (+\(url.absoluteString))"
    }

    public static func lookup(_ port: UInt16, session: URLSession = .shared) async throws -> PortIntel {
        guard let url = url(for: port) else { throw URLError(.badURL) }
        var request = URLRequest(url: url, timeoutInterval: 15)
        request.setValue(userAgent(projectURL: Bundle.main.object(forInfoDictionaryKey: "ENGFIssuesURL") as? String),
                         forHTTPHeaderField: "User-Agent")
        let (data, response) = try await session.data(for: request, atMost: 1_048_576, delegate: SameHostRedirects())
        guard (response as? HTTPURLResponse)?.statusCode == 200, let intel = parse(data, port: port) else { throw URLError(.cannotParseResponse) }
        return intel
    }
}
