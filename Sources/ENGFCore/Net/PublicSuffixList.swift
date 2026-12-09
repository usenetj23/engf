import Foundation
import os

public struct PublicSuffixList: Sendable {
    private var exact: Set<String> = []
    private var wildcards: Set<String> = []
    private var exceptions: Set<String> = []

    public var count: Int { exact.count + wildcards.count + exceptions.count }
    public var isEmpty: Bool { count == 0 }

    public init(text: String) {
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

    public init(url: URL) throws { self.init(text: try String(contentsOf: url, encoding: .utf8)) }

    private func suffixLength(_ labels: [Substring]) -> Int {
        for i in labels.indices {
            let candidate = labels[i...].joined(separator: ".")
            if exceptions.contains(candidate) { return labels.count - i - 1 }
            if exact.contains(candidate) { return labels.count - i }
            if i + 1 < labels.count, wildcards.contains(labels[(i + 1)...].joined(separator: ".")) { return labels.count - i }
        }
        return 1
    }

    public func registrableDomain(of host: String) -> String {
        let labels = host.split(separator: ".")
        guard labels.count > 1 else { return host }
        let take = min(labels.count, suffixLength(labels) + 1)
        return labels.suffix(take).joined(separator: ".")
    }
}

extension DomainName {
    private static let installedList = OSAllocatedUnfairLock<PublicSuffixList?>(initialState: nil)

    public static func install(publicSuffixList list: PublicSuffixList?) {
        installedList.withLock { $0 = list.flatMap { $0.isEmpty ? nil : $0 } }
    }

    static func listedBaseDomain(of host: String) -> String? {
        installedList.withLock { $0?.registrableDomain(of: host) }
    }
}
