import Foundation
import Testing

@Suite struct ThemeTokenTests {
    static let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../Sources/ENGFUI").standardizedFileURL

    static let allowedRadii: [(file: String, literal: String, reason: String)] = [
        ("ConnectionAlertView.swift", "cornerRadius: 0", "the glass fills the whole window"),
        ("AlertBubble.swift", "cornerRadius: 24", "the bubble's own shape, rounder than any card"),
        ("SidebarRuleRows.swift", "cornerRadius: 3", "a colour swatch"),
        ("FlowDiagramCard.swift", "cornerRadius: 3", "a thin bar in the diagram"),
        ("GraphCanvas.swift", "cornerRadius: 2", "a flag clipped in the canvas"),
        ("GraphCanvas.swift", "cornerRadius: 6", "the ground behind a caption in the canvas"),
        ("MenuBarActivity.swift", "cornerRadius: 4", "the small value label on the chart"),
        ("AlertInspector.swift", "cornerRadius: 6", "a block of command text"),
        ("RuleDetailSections.swift", "cornerRadius: 3", "a colour swatch"),
    ]

    static func swiftFiles() -> [URL] {
        let walker = FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)
        return (walker?.allObjects as? [URL] ?? []).filter { $0.pathExtension == "swift" }
    }

    static func matches(_ pattern: String, in text: String) -> [String] {
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(text.startIndex..., in: text)
        return regex.matches(in: text, range: range).compactMap { Range($0.range, in: text).map { String(text[$0]) } }
    }

    @Test func sourcesAreFound() {
        #expect(Self.swiftFiles().count > 100)
    }

    @Test func errorsUseTheProblemColour() throws {
        var found: [String] = []
        for file in Self.swiftFiles() where file.lastPathComponent != "Theme.swift" {
            let text = try String(contentsOf: file, encoding: .utf8)
            for hit in Self.matches(#"foregroundStyle\(\.red\)|Color\.red\b"#, in: text) {
                found.append("\(file.lastPathComponent): \(hit)")
            }
        }
        #expect(found.isEmpty, "use Theme.problem or Theme.denied: \(found)")
    }

    static let palettes: [String: String] = [
        "GraphStyle.swift": "one colour per kind of device in the graph",
        "ProfileAppearance.swift": "the colours a profile icon can have",
        "AppModel+RuleRows.swift": "the blocklist rows, a preview of rules",
        "AppModel+Separators.swift": "the colour of a new rule group, a stored choice",
        "AppModel+Scanners.swift": "the colour of a new rule group, a stored choice",
        "AppModel+TrackerBlocking.swift": "the colour of a new rule group, a stored choice",
    ]

    @Test func stateColoursUseTokens() throws {
        var found: [String] = []
        for file in Self.swiftFiles() where file.lastPathComponent != "Theme.swift" && Self.palettes[file.lastPathComponent] == nil {
            let code = try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.joined(separator: "\n")
            for hit in Self.matches(#"(?<![A-Za-z0-9_.])\.(red|orange|green|yellow)\b|Color\.(red|orange|green|yellow)\b"#, in: code) {
                found.append("\(file.lastPathComponent): \(hit)")
            }
        }
        #expect(found.isEmpty, "use Theme.denied, Theme.problem, Theme.attention or Theme.allowed: \(found)")
    }

    @Test func cornerRadiiUseTokens() throws {
        var found: [String] = []
        for file in Self.swiftFiles() {
            let text = try String(contentsOf: file, encoding: .utf8)
            for hit in Self.matches(#"cornerRadius: [0-9][0-9.]*"#, in: text) {
                let allowed = Self.allowedRadii.contains { $0.file == file.lastPathComponent && $0.literal == hit }
                if !allowed { found.append("\(file.lastPathComponent): \(hit)") }
            }
        }
        #expect(found.isEmpty, "use Theme.Radius or add the literal with a reason: \(found)")
    }
}
