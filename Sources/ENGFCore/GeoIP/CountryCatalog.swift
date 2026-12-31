import Foundation
import Synchronization

public enum CountryCatalog {
    public struct Country: Sendable, Hashable, Identifiable {
        public let code: String
        public var name: String { CountryCatalog.name(of: code) }
        public var id: String { code }
    }

    private static let notCountries: Set<String> = ["EU", "EZ", "UN", "QO", "ZZ", "XA", "XB"]
    private static let filedElsewhere: Set<String> = ["AC", "CP", "CQ", "DG", "EA", "IC", "TA"]
    private static let english = Locale(identifier: "en_US")

    public static let all: [Country] = {
        var codes = Set(Locale.Region.isoRegions.map(\.identifier).filter { code in
            code.count == 2 && code.allSatisfy { $0.isASCII && $0.isUppercase } && Locale.Region(code).subRegions.isEmpty
        })
        codes.insert("XK")
        return codes.subtracting(notCountries).subtracting(filedElsewhere)
            .map { Country(code: $0) }.sorted { $0.code < $1.code }
    }()
    private static let codes = Dictionary(all.map { (storedName(of: $0.code), $0.code) }, uniquingKeysWith: { first, _ in first })

    public static func name(of code: String) -> String { name(of: code, in: Localization.locale) }

    public static func storedName(of code: String) -> String { name(of: code, in: english) }

    static func shownNames(_ text: String) -> String? {
        let known = text.components(separatedBy: ", ").map { codes[$0] }
        guard known.allSatisfy({ $0 != nil }) else { return nil }
        return known.compactMap(\.self).map(name(of:)).joined(separator: ", ")
    }

    private static let titles = Mutex<[String: [String: String]]>([:])

    static func title(of code: String, stored: String) -> String {
        let language = Localization.language
        guard language != "en" else { return stored }
        return titles.withLock { titles in
            if titles[language] == nil {
                titles[language] = Dictionary(uniqueKeysWithValues: all.map { ($0.code, $0.name) })
            }
            return titles[language]?[code]
        } ?? stored
    }

    private static func name(of code: String, in locale: Locale) -> String {
        let upper = code.uppercased()
        return locale.localizedString(forRegionCode: upper) ?? upper
    }

    public static func matching(_ query: String) -> [Country] {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return sorted(all) }
        return sorted(all.filter { $0.name.localizedCaseInsensitiveContains(q) || storedName(of: $0.code).localizedCaseInsensitiveContains(q)
            || $0.code.caseInsensitiveCompare(q) == .orderedSame })
    }

    private static func sorted(_ countries: [Country]) -> [Country] {
        countries.map { ($0, $0.name) }.sorted { $0.1.localizedStandardCompare($1.1) == .orderedAscending }.map(\.0)
    }
}
