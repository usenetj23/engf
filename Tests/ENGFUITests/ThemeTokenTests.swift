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
        ("GraphPicture.swift", "cornerRadius: 2", "a flag clipped in the graph"),
        ("GraphPicture.swift", "cornerRadius: 6", "the ground behind a caption in the graph"),
        ("MenuBarActivity.swift", "cornerRadius: 4", "the small value label on the chart"),
        ("AlertInspector.swift", "cornerRadius: 6", "a block of command text"),
        ("RuleDetailSections.swift", "cornerRadius: 3", "a colour swatch"),
    ]

    static let allowedGaps: [(file: String, literal: String, count: Int, reason: String)] = [
        ("AlertBubble.swift", ".padding(.horizontal, 14)", 1, "the bubble's own shape, rounder than any card"),
        ("AlertBubble.swift", ".padding(.vertical, 10)", 1, "the bubble's own shape, rounder than any card"),
        ("AlertRoute.swift", ".padding(.top, -5)", 1, "pulls the arrow head onto the end of its line"),
        ("AlertFacts.swift", "horizontalSpacing: 14", 1, "the column gap of the alert's facts"),
        ("ConnectionAlertView.swift", ".padding(40)", 1, "room around a preview"),
        ("RuleActionFields.swift", ".padding(.vertical, 10)", 1, "the height of an action tile"),
        ("RuleEditorParts.swift", ".padding(.horizontal, 10)", 1, "the action capsule at the end of the rule line"),
        ("RuleEditorParts.swift", ".padding(.vertical, 5)", 1, "the action capsule at the end of the rule line"),
        ("MenuBarWidgetGrid.swift", ".padding(.horizontal, 11)", 1, "keeps the number inside the ring"),
        ("MenuBarWidgetGrid.swift", "spacing: 3", 1, "an arrow and its amount in a small widget"),
        ("TrafficOverview.swift", ".padding(.horizontal, 20)", 1, "keeps the number inside the ring"),
        ("TrafficInsightCards.swift", ".padding(.leading, 22)", 1, "lines up with the text after the icon"),
        ("TrafficRankedCards.swift", "spacing: 5", 1, "an app row over its share bar"),
        ("TrafficGraphStage.swift", "spacing: 3", 1, "the two dots of the size sample in the legend"),
        ("MapPlacesPanel.swift", "spacing: 3", 1, "a place name over its share bar"),
        ("MapPath.swift", ".padding(.vertical, 7)", 1, "the height of the path bar"),
        ("BlocklistCheckCard.swift", ".padding(.vertical, 7)", 1, "the height of the check field"),
        ("CaptureAdviceView.swift", "spacing: 3", 1, "a title over its advice"),
        ("KnownNetworksSheet.swift", "spacing: 14", 1, "between the parts of the sheet"),
        ("StatTile.swift", ".padding(lineWidth / 2 + CGFloat(index) * (lineWidth + 4))", 1, "the rings of a gauge, inset by their own width"),
        ("RulesScreen+Table.swift", "columnSpacing: 9", 1, "the gap between table columns, read by the table view"),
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
        "RuleGroupColorMenu.swift": "the names of the colours a rule group can have",
        "AppModel+RuleRows.swift": "the blocklist rows, a preview of rules",
        "AppModel+AgentProfile.swift": "the colour of a new rule group, a stored choice",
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

    @Test func gapsUseTokens() throws {
        var found: [String: Int] = [:]
        for file in Self.swiftFiles() {
            for gap in Self.literalGaps(in: try Self.code(of: file)) { found["\(file.lastPathComponent): \(gap)", default: 0] += 1 }
        }
        var allowed: [String: Int] = [:]
        for entry in Self.allowedGaps { allowed["\(entry.file): \(entry.literal)", default: 0] += entry.count }
        let unexpected = found.filter { allowed[$0.key] == nil }.keys.sorted()
        let stale = allowed.filter { found[$0.key] == nil }.keys.sorted()
        let miscounted = found.compactMap { key, n in allowed[key].flatMap { $0 == n ? nil : "\(key) occurs \(n), listed \($0)" } }.sorted()
        #expect(unexpected.isEmpty, "use Theme.Spacing or add the literal with a reason: \(unexpected)")
        #expect(stale.isEmpty, "allowed literals that no longer occur: \(stale)")
        #expect(miscounted.isEmpty, "\(miscounted)")
    }

    static func code(of file: URL) throws -> String {
        try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
            .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.joined(separator: "\n")
    }

    static func literalGaps(in code: String) -> [String] {
        let chars = Array(code)
        var out: [String] = []
        let starts = #"\.padding\(|EdgeInsets\(|Spacer\(minLength:|(?<![A-Za-z])[A-Za-z]*[sS]pacing: *"#
        guard let regex = try? NSRegularExpression(pattern: starts) else { return [] }
        let ns = code as NSString
        for match in regex.matches(in: code, range: NSRange(location: 0, length: ns.length)) {
            let head = ns.substring(with: match.range)
            guard let from = Range(match.range, in: code).map({ code.distance(from: code.startIndex, to: $0.upperBound) }) else { continue }
            let inParens = head.contains("(")
            var depth = inParens ? 1 : 0, end = from
            while end < chars.count {
                let c = chars[end]
                if c == "(" || c == "[" { depth += 1 }
                if c == ")" || c == "]" { depth -= 1 }
                if inParens ? depth == 0 : (depth < 0 || (depth == 0 && ",{\n".contains(c))) { break }
                end += 1
            }
            let raw = String(chars[from..<Swift.min(end, chars.count)]), argument = raw.trimmingCharacters(in: .whitespaces)
            guard matches(#"^[A-Z][A-Za-z]* *="#, in: argument).isEmpty else { continue }
            guard !matches(#"(?<![A-Za-z0-9_.])([0-9]*\.[0-9]+|[1-9][0-9]*)(?![A-Za-z0-9_])"#, in: argument).isEmpty else { continue }
            out.append(inParens ? head + raw + ")" : head.trimmingCharacters(in: .whitespaces) + " " + argument)
        }
        return out
    }

    @Test func theGapGuardFindsLiterals() {
        let sample = """
            VStack(spacing: 7) { }.padding(.horizontal, 9).padding(3).padding([.top, .leading], 4) HStack(spacing: 0)
            .padding(.horizontal,6) .padding(CGFloat(3)) HStack(spacing: Theme.Spacing.xs + 2) { } Spacer(minLength: 4) Spacer(minLength: 0)
            .padding(0.5) static let spacing: CGFloat = 8 Grid(horizontalSpacing: 14, verticalSpacing: Theme.Spacing.s) .padding(.top, Theme.Spacing.xxs) EdgeInsets(top: 1, leading: 0)
            """
        #expect(Self.literalGaps(in: sample).sorted() == [
            "spacing: 7", ".padding(.horizontal, 9)", ".padding(3)", ".padding([.top, .leading], 4)", ".padding(.horizontal,6)",
            ".padding(CGFloat(3))", "spacing: Theme.Spacing.xs + 2", "Spacer(minLength: 4)", ".padding(0.5)", "horizontalSpacing: 14",
            "EdgeInsets(top: 1, leading: 0)",
        ].sorted())
    }
}
