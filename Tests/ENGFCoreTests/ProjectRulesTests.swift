import Foundation
import Testing

@Suite("Project rules") struct ProjectRulesTests {
    private static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../..").standardizedFileURL

    private static func codeLines() throws -> [(place: String, code: String)] {
        var lines: [(String, String)] = []
        for folder in ["Sources", "Extension"] {
            let base = root.appendingPathComponent(folder)
            guard let files = FileManager.default.enumerator(at: base, includingPropertiesForKeys: nil) else { continue }
            for case let url as URL in files where url.pathExtension == "swift" {
                let text = try String(contentsOf: url, encoding: .utf8)
                for (number, line) in text.split(separator: "\n", omittingEmptySubsequences: false).enumerated() {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.hasPrefix("//"), !trimmed.hasPrefix("*") else { continue }
                    lines.append(("\(folder)/\(url.path.dropFirst(base.path.count + 1)):\(number + 1)", String(line)))
                }
            }
        }
        return lines
    }

    private static func literals(_ line: String) -> [String] {
        var found: [String] = [], current = "", inside = false, escaped = false
        var previous: Character = " "
        for ch in line {
            if inside {
                if escaped { escaped = false } else if ch == "\\" { escaped = true } else if ch == "\"" { inside = false; found.append(current); current = ""; continue }
                current.append(ch)
            } else if ch == "\"" {
                inside = true
            } else if ch == "/", previous == "/" {
                break
            }
            previous = ch
        }
        return found
    }

    @Test func noDashMiddleDotOrBulletInStrings() throws {
        let forbidden: Set<Character> = ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"]
        let lines = try Self.codeLines()
        #expect(lines.count > 10_000)
        var insideMultiline = false, file = ""
        for (place, code) in lines {
            let thisFile = String(place.prefix { $0 != ":" })
            if thisFile != file { file = thisFile; insideMultiline = false }
            let delimiters = code.components(separatedBy: "\"\"\"").count - 1
            let texts = insideMultiline && delimiters == 0 ? [code] : Self.literals(code)
            for literal in texts where literal.contains(where: forbidden.contains) {
                Issue.record("em dash, en dash, middle dot or bullet in a string at \(place): \(literal)")
            }
            if delimiters % 2 == 1 { insideMultiline.toggle() }
        }
    }

    @Test func noPrintStatements() throws {
        let call = try Regex(#"(^|[^.\w])print\("#)
        for (place, code) in try Self.codeLines() where code.contains(call) && !code.contains("func print(") {
            Issue.record("print() at \(place): use os.Logger")
        }
    }
}
