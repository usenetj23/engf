import ENGFRust
import Foundation
import Network

public enum ExitLookupSource: String, Sendable, Codable, Hashable, CaseIterable {
    case openDNS
    case https

    public var title: String {
        switch self {
        case .openDNS: "OpenDNS (DNS)"
        case .https: tr("HTTPS address")
        }
    }
}

public enum WhenExitUnknown: String, Sendable, Codable, Hashable, CaseIterable {
    case block, allow

    public var title: String { self == .block ? tr("Block") : tr("Allow") }
}

public struct ExitCountryRule: Sendable, Codable, Hashable {
    public static let maximumCountries = 250

    public var countries: [String]
    public var whenUnknown: WhenExitUnknown

    public init(countries: [String], whenUnknown: WhenExitUnknown = .block) {
        var seen = Set<String>()
        self.countries = countries.map { $0.uppercased() }.filter { Self.isCode($0) && seen.insert($0).inserted }
            .prefix(Self.maximumCountries).map { $0 }
        self.whenUnknown = whenUnknown
    }

    static func isCode(_ text: String) -> Bool {
        text.utf8.count == 2 && text.utf8.allSatisfy { $0 >= 65 && $0 <= 90 }
    }

    public func permits(exit: String?) -> Bool {
        guard let exit, Self.isCode(exit.uppercased()) else { return whenUnknown == .allow }
        return countries.contains(exit.uppercased())
    }

    public var phrase: String {
        stored("only when leaving through \(countries.map { CountryCatalog.storedName(of: $0) }.joined(separator: ", "))")
    }
}

public struct ExitReading: Sendable, Hashable {
    public var address: String
    public var country: String?
    public var at: Date

    public init(address: String, country: String?, at: Date) { self.address = address; self.country = country; self.at = at }
}

public enum ExitAddress {
    public static let dnsName = "myip.opendns.com"
    public static let dnsResolver = "208.67.222.222"
    public static let maximumBodyBytes = 4_096

    public static func isPublic(_ text: String) -> Bool {
        guard let address = IPAddress(text) else { return false }
        return !MMDBGeoIP.isNonRoutable(address)
    }

    public static func fromDNSReply(_ data: Data, id: UInt16) -> String? {
        guard let answer = DNSMessage.answers(in: data), answer.id == id, answer.name == dnsName else { return nil }
        return answer.addresses.first(where: isPublic)
    }

    public static func fromBody(_ data: Data) -> String? {
        guard !data.isEmpty, data.count <= maximumBodyBytes, let text = String(data: data, encoding: .utf8) else { return nil }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if isPublic(trimmed) { return IPAddress(trimmed)?.description }
        for line in trimmed.split(whereSeparator: \.isNewline) where line.hasPrefix("ip=") {
            let value = String(line.dropFirst(3)).trimmingCharacters(in: .whitespaces)
            if isPublic(value) { return IPAddress(value)?.description }
        }
        return nil
    }

    public static func validURL(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.count <= 2_048, let url = URL(string: trimmed), url.scheme?.lowercased() == "https",
              let host = url.host, !host.isEmpty, url.user == nil, url.password == nil else { return nil }
        return url
    }
}

public struct ExitRefreshPlanner: Sendable {
    public static func networkKey(of path: NWPath) -> String {
        networkKey(isSatisfied: path.status == .satisfied, interfaceNames: path.availableInterfaces.map(\.name))
    }

    public static var interval: TimeInterval { engf_exit_wait(false) }
    public static var retryAfterFailure: TimeInterval { engf_exit_wait(true) }

    private var lastAttempt: Date?
    private var lastKey: String?
    private var lastFailed = false

    public init() {}

    public static func networkKey(isSatisfied: Bool, interfaceNames: [String]) -> String {
        (isSatisfied ? "up:" : "down:") + interfaceNames.sorted().joined(separator: ",")
    }

    public mutating func isDue(now: Date, networkKey: String, isUsed: Bool) -> Bool {
        guard isUsed else { lastAttempt = nil; lastKey = nil; lastFailed = false; return false }
        let isDue = engf_exit_is_due(lastAttempt?.timeIntervalSinceReferenceDate ?? .nan, lastFailed, lastKey == networkKey, now.timeIntervalSinceReferenceDate)
        if isDue { (lastAttempt, lastKey) = (now, networkKey) }
        return isDue
    }

    public mutating func finished(succeeded: Bool) { lastFailed = !succeeded }
}

public extension RuleEngine.Configuration {
    static let defaultExitKey = ""

    func exitCountry(through interface: NetworkInterface) -> String? {
        let value = exitCountries[interface.name] ?? exitCountries[Self.defaultExitKey]
        return value.flatMap { $0.isEmpty ? nil : $0 }
    }
}
