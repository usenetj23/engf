import Foundation

public enum RuleExportName {
    static let maximumLabel = 80
    static let maximumNameBytes = 255

    public static func fileName(for rules: [Rule], now: Date = Date()) -> String {
        let rules = rules.filter { !$0.lifetime.endsWithSession }
        guard rules.count == 1, let rule = rules.first else {
            let day = now.formatted(.iso8601.year().month().day())
            return "eNGF \(rules.count) Rules \(day).json"
        }
        let bare = "eNGF Rule \(rule.id.uuidString)"
        var label = Self.label(of: rule)
        while !label.isEmpty, bare.utf8.count + 1 + label.utf8.count + ".json".utf8.count > maximumNameBytes { label.removeLast() }
        label = label.trimmingCharacters(in: .whitespaces)
        return label.isEmpty ? "\(bare).json" : "\(bare) \(label).json"
    }

    static func label(of rule: Rule) -> String {
        let name = rule.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let firstNote = rule.notes.split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
        let text = name.isEmpty ? firstNote : name
        let unsafe = CharacterSet(charactersIn: "/:\\\0").union(.controlCharacters).union(.newlines)
        let cleaned = text.unicodeScalars.map { unsafe.contains($0) ? " " : String($0) }.joined()
            .split(separator: " ", omittingEmptySubsequences: true).joined(separator: " ")
        let trimmed = cleaned.trimmingCharacters(in: CharacterSet(charactersIn: ". ")).prefix(maximumLabel)
        return String(trimmed).trimmingCharacters(in: .whitespaces)
    }
}
