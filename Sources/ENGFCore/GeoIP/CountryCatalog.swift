import Foundation

public enum CountryCatalog {
    public struct Country: Sendable, Hashable, Identifiable {
        public let code: String
        public let name: String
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
            .map { Country(code: $0, name: name(of: $0)) }
            .sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }()

    public static func name(of code: String) -> String {
        let upper = code.uppercased()
        return english.localizedString(forRegionCode: upper) ?? upper
    }

    public static func matching(_ query: String) -> [Country] {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return all }
        return all.filter { $0.name.localizedCaseInsensitiveContains(q) || $0.code.caseInsensitiveCompare(q) == .orderedSame }
    }
}
