import Foundation
import Testing
@testable import ENGFCore

extension SigmaImport {
    static func convertFile(_ text: String) throws(SigmaImportError) -> [SigmaImportResult] { try convertFile(Data(text.utf8)) }
    static func convert(_ text: String) throws -> SigmaImportResult { try #require(try convertFile(text).first) }
}

@Suite("Sigma rules in the library")
struct SigmaCoreTests {
    private struct Meaning: Equatable {
        let title: String, notes: String, sigmaID: String?, severity: AlertSeverity, mode: CustomAlertRule.MatchMode, clauses: [CustomRuleClause]
        init(_ rule: CustomAlertRule) {
            (title, notes, sigmaID, severity, mode, clauses) = (rule.title, rule.notes, rule.sigmaID, rule.severity, rule.matchMode, rule.clauses)
        }
    }

    private struct Made { var text = "", isNew = false, hasListUnderAnd = false }

    private func rule(_ random: inout SeededGenerator) -> Made {
        func one<T>(_ items: [T]) -> T { items.randomElement(using: &random)! }
        func chance(_ part: Int) -> Bool { Int.random(in: 0..<part, using: &random) == 0 }
        let texts = ["evil.example", "'a: b'", "\"tab # no\"", "é", "it's", "x#y", "\"q\\\"u\\\\\"", ".onion", "a:b", "ß\u{65}\u{301}"]
        func value(_ field: String) -> String {
            if chance(80) { return one(["''", "\"\"", String(repeating: "v", count: 201)]) }
            return switch field {
            case "ip": one(["203.0.113.7", "2001:db8::1", "'10.0.0.1'"])
            case "range": chance(20) ? "text" : one(["203.0.113.7", "2001:db8::/32", "10.0.0.0/8", "'10.0.0.0/8'"])
            case "protocol": one(["tcp", "'udp'", "icmp"])
            case "program": one(texts.filter { !$0.contains("\\") })
            case "port": chance(20) ? "text" : one(["22", "'443'", "0", "65535"])
            default: one(texts)
            }
        }
        func followed(_ kind: String) -> String {
            let text = value(kind)
            return ["it's", texts[6]].contains(text) ? "plain" : text
        }
        func pair(_ indent: String) -> String {
            var (name, kind) = one([("DestinationIp", "ip"), ("dst_ip", "ip"), ("DestinationPort", "port"), ("DST-PORT", "port"), ("Image", "program"), ("QueryName", ""), ("tls.server_name", ""), ("Protocol", "protocol")])
            var key = chance(60) ? one(["CommandLine", "ip", "url", "EventID"]) : name
            if chance(12) { key += one(["|contains", "|startswith", "|cidr", "|gt"]) } else if !chance(3) {
                key += one(kind == "port" ? ["|gt", "|lt"] : kind == "ip" ? ["|contains"] : name == "Protocol" ? [""] : ["|contains", "|startswith", "|endswith", "|CONTAINS"])
            }
            if kind == "ip", key.hasSuffix("|cidr") { kind = "range" }
            if chance(6) { key += "|all" }
            if chance(40) { key += one(["|re", "|base64", "|"]) }
            if chance(12) { key = "'\(key)'" }
            switch Int.random(in: 0..<5, using: &random) {
            case 0: return "\(key): [\((0..<Int.random(in: 1...3, using: &random)).map { _ in followed(kind) }.joined(separator: ", "))]"
            case 1: return "\(key):" + (0..<Int.random(in: 1...3, using: &random)).map { _ in "\n\(indent)  - \(value(kind))" }.joined()
            case 2: return "\(key): \(followed(kind))   # why"
            default: return "\(key): \(value(kind))"
            }
        }
        func map(_ indent: String) -> [String] {
            var seen = Set<String>()
            return (0..<Int.random(in: 1...3, using: &random)).map { _ in pair(indent) }.filter { seen.insert(String($0.prefix { $0 != ":" }).replacing("'", with: "")).inserted }
        }
        var made = Made(), lists = Set<String>()
        var lines = one([["title: Name"], ["title: 'Quoted: name'"], [], ["title: " + String(repeating: "é", count: 130)], ["# first", "title: T   # last"]])
        if chance(2) { lines.append("id: 9f1e") }
        if !chance(3) { lines.append("level: " + one(["low", "HIGH", "critical", "medium", "informational", "odd"])) }
        if chance(3) { lines += ["description: |", "  Two lines", "", "    of prose"] }
        if chance(30) { return Made(text: lines.joined(separator: "\n") + "\ndetection: none") }
        lines.append("detection:")
        for name in ["sel", "x_a", "x_b"] {
            lines.append("  \(name):")
            if chance(4) {
                lists.insert(name)
                for _ in 0..<Int.random(in: 1...3, using: &random) {
                    let pairs = map("      ")
                    lines += ["    - \(pairs[0])"] + pairs.dropFirst().map { "      \($0)" }
                }
            } else { lines += map("    ").map { "    \($0)" } }
        }
        if chance(40) { lines.append("  timeframe: 5m") }
        let condition = one(["sel", "sel", "sel and x_a", "sel or x_b", "1 of them", "all of them", "1 of x_*", "all of x_*", "any of x*", "sel AND x_a and x_b", "(sel or x_a)",
                             "sel and not x_a", "not sel", "missing", "sel or missing", "1 of y*", "sel and 1 of y*", "count(sel) > 5", "sel and x_a or x_b", "sel or x_a and x_b"])
        let words = condition.lowercased().split(separator: " ")
        made.isNew = words.first == "any" || words.contains("and") && words.contains("or")
        made.hasListUnderAnd = !lists.isEmpty && (words.contains("and") || words.first == "all")
        if !chance(40) { lines.append("  condition: \(condition)") }
        made.text = lines.joined(separator: chance(10) ? "\r\n" : "\n")
        return made
    }

    @Test func filesGiveTheRulesTheyGave() throws {
        var random = SeededGenerator(9)
        var taken = 0, refused = 0
        for _ in 0..<6_000 {
            let made = (0..<Int.random(in: 1...3, using: &random)).map { _ in rule(&random) }
            let text = made.map(\.text).joined(separator: "\n---\n")
            let old = try ReferenceSigmaImport.convertFile(text), new = try SigmaImport.convertFile(text)
            try #require(old.count == new.count && new.count == made.count, "\(text)")
            for (made, (old, new)) in zip(made, zip(old, new)) {
                try #require(new.rules.isEmpty != new.warnings.isEmpty, "\(made.text)\n\(new)")
                if new.warnings.isEmpty { taken += 1 } else { refused += 1 }
                if made.isNew { continue }
                try #require(old.warnings.isEmpty == new.warnings.isEmpty, "\(made.text)\n\(old.warnings)\n\(new.warnings)")
                if old.warnings.isEmpty, !made.hasListUnderAnd { try #require(old.rules.map(Meaning.init) == new.rules.map(Meaning.init), "\(made.text)") }
            }
        }
        #expect(taken > 3_000 && refused > 3_000, "\(taken) \(refused)")
    }

    @Test func rulesMayHoldWhatTheyMight() {
        for field in CustomRuleField.allCases { #expect(CustomRuleOperator.supported(for: field) == CustomRuleOperator.referenceSupported(for: field)) }
        var random = SeededGenerator(10)
        let long = String(repeating: "e\u{301}", count: 200)
        let values = ["22", "+5", "-0", "+", "9223372036854775807", "9223372036854775808", "1e3", "٣", " 7 ", "10.0.0.0/8", "10.0.0.0/33", "::/0", "::1%lo0", "1.2.3.4/+8", "1.2.3.4/", "\0", "e\u{301}", "a\n", long, long + "x", ""]
        var seen = Set<String>(), fine = 0
        for _ in 0..<60_000 {
            func list(_ most: Int) -> [String] { (0..<Int.random(in: 0...most, using: &random)).map { _ in values.prefix(Bool.random(using: &random) ? 5 : values.count).randomElement(using: &random)! } }
            let clauses = (0..<[1, 1, 1, 2, 3, 0, 16, 17].randomElement(using: &random)!).map { _ in
                let field = CustomRuleField.allCases.randomElement(using: &random)!
                let op = (Int.random(in: 0..<8, using: &random) == 0 ? CustomRuleOperator.allCases : CustomRuleOperator.supported(for: field)).randomElement(using: &random)!
                return CustomRuleClause(field: field, op: op, values: list(3), upperValues: list(3))
            }
            let rule = CustomAlertRule(title: ["T", "T", "T", " \t", ""].randomElement(using: &random)!, clauses: clauses)
            let problem = rule.referenceProblem()
            #expect(rule.validationProblem() == problem)
            if let clause = clauses.first { #expect(clause.validationProblem() == clause.referenceProblem()) }
            if let problem { seen.insert(problem) } else { fine += 1 }
        }
        #expect(seen.count > 60 && fine > 1_000, "\(seen.count) \(fine)")
    }

    @Test("Where the library decides differently on purpose", arguments: [
        ("    Image|endswith: '*\\cmd.exe'", 1, 0),
        ("    port: 1\n    port: 2", 1, -1), ("    host|contains|endswith: x", 1, 0),
        ("    host: [a, [b, c]]", 1, -1), ("    port:\n      - a: 1\n      - 2", 1, 0),
        ("    host: \"\(String(repeating: "a", count: 195))\\\"\" # why", 0, 1), ("    host: \(String(repeating: "a", count: 194))'s # why", 0, 1),
        ("    host: 'it''s'", 1, 1), ("    host: \"\\x41\"", 1, 1), ("    host: \"\\q\"", 1, -1), ("    host: 'a' b", 1, -1),
        ("    Image|endswith: /usr/bin/curl", 1, 0), ("    DestinationIp: 10.0.0.0/8", 1, 0), ("    port: 65536", 1, 0), ("    Protocol: 58", 1, 0), ("    ja3: abc", 1, 0),
        ("    SourceIp: 1.2.3.4", 1, 0),
        ("    host|contains: ' a'", 1, 0),
    ])
    func namedDifferences(fields: String, before: Int, now: Int) throws {
        let text = "detection:\n  s:\n\(fields)\n  condition: s"
        #expect(try ReferenceSigmaImport.convertFile(text)[0].rules.count == before)
        #expect(((try? SigmaImport.convertFile(text)[0].rules.count) ?? -1) == now)
    }

    @Test("What eNGF writes another way is brought into its form")
    func meanings() throws {
        let fields = "    Image|endswith: '\\curl.exe'\n    Protocol: 6\n    port: 0443\n    dst_ip: 2001:0DB8:0:0:0:0:0:1"
        let clauses = try SigmaImport.convert("detection:\n  s:\n\(fields)\n  condition: s").rules[0].clauses
        #expect(clauses.map(\.values) == [["curl"], ["tcp"], ["443"], ["2001:db8::1"]] && clauses.allSatisfy { $0.op == .equals })
    }

    @Test("One of the maps in a list is enough, next to another selection too")
    func listsUnderAnd() throws {
        let text = "detection:\n  a:\n    host: x\n  b:\n    - port: 1\n    - port: 2\n  condition: a and b"
        #expect(try SigmaImport.convert(text).rules.map { $0.clauses.flatMap(\.values) } == [["x", "1"], ["x", "2"]])
        #expect(try ReferenceSigmaImport.convertFile(text)[0].rules.map { $0.clauses.flatMap(\.values) } == [["x", "1", "2"]])
    }

    @Test("Each reason has its sentence, with the name of the rule", arguments: [
        ("", "no detection block: nothing to import"), ("detection:\n  s:\n    port: 1", "no detection.condition: nothing to import"),
        ("s:" + String(repeating: "s", count: 1_001), "the condition is longer than \(1_000.formatted()) characters, nothing was imported"),
        ("detection:\n  timeframe: 5m\n  condition: s", "“timeframe” is not supported"),
        ("s:s near s", "condition “s near s”: aggregation (count/near) is not supported"), ("s:not s", "condition “not s”: “not” is not supported"),
        ("s:s s", "condition “s s” is not understood"), ("s:t", "t: named by the condition but missing from detection"),
        ("s:many", "it would take more than 64 rules or 2 MB"), ("s:all", "More than 16 conditions"), ("s:text", "text[0]: not a field→value map"),
        ("s:field", "field[0]: field “cmd” has no eNGF flow equivalent"),
        ("s:modifier", "modifier[0]: modifier “|re” on “host” is not supported"), ("s:none", "none[0]: “host” carries no value"),
        ("s:wild", "wild[0]: wildcards as in “a*” are not supported"), ("s:value", "value[0]: Remote port: “x” is not a number"),
        ("s:star", "star[0]: a backslash before * or ?, as in “a\\*”, is not supported"),
        ("s:path", "path[0]: “/a/b” asks for more than the name of a program, and eNGF records only that"),
        ("s:never", "never[0]: “http” is never what eNGF records in this field"), ("s:space", "space[0]: “ a” begins or ends with a space, which is not supported"),
        ("logsource:\n  category: file_event\ndetection:\n  s:\n    image: a\n  condition: s", "it is about programs in “file_event”, not about connections"),
        ("correlation:\n  rules: a\n", "“correlation” is not supported"),
    ])
    func sentences(of rule: String, sentence: String) throws {
        let selections = "\n  s:\n    port: 1\n  many:\n" + String(repeating: "    - port: 1\n", count: 65)
            + "  all:\n    port|all: [\(Array(repeating: "1", count: 17).joined(separator: ", "))]\n  text: a\n  field:\n    cmd: 1\n  modifier:\n    host|re: a\n"
            + "  none:\n    host: []\n  wild:\n    host: a*\n  value:\n    port: x\n  star:\n    host: a\\*\n  path:\n    image: /a/b\n  never:\n    protocol: http\n  space:\n    host|contains: ' a'\n"
        let text = "title: Name\n" + (rule.hasPrefix("s:") ? "detection:\(selections)  condition: \(rule.dropFirst(2))" : rule)
        let result = try SigmaImport.convert(text)
        #expect(result.rules.isEmpty && result.warnings == ["Name: " + sentence])
    }

    @Test("A rule that another part counts on, and one that cannot be read, say so and leave the others")
    func otherRulesOfTheFile() throws {
        let rule = { (name: String) in "title: \(name)\nname: \(name)\ndetection:\n  s:\n    port: 1\n  condition: s\n" }
        let results = try SigmaImport.convertFile([rule("base"), "title: Many\ncorrelation:\n  rules:\n    - base\n", "title: Odd\na: \"\\q\"\n", rule("other")].joined(separator: "---\n"))
        #expect(results.map(\.warnings) == [["base: “correlation” in the same file uses this rule, and is not supported"], ["Many: “correlation” is not supported"],
                                            ["Sigma rule: malformed YAML at line 14: “\\q” is not a known escape"], []])
        #expect(results.map(\.rules.count) == [0, 0, 0, 1])
    }

    @Test("Each mistake in the file has its sentence", arguments: [
        ("a: " + String(repeating: "x", count: 10_000), "the line is longer than \(10_000) characters"), ("a: &b", "anchors, aliases and tags are not supported"),
        ("a: {b: 1}", "flow mappings ({a: b}) are not supported"), ("a: [b, [c]]", "a list in brackets may only hold values, on one line"),
        ("a: 'b", "quotes that do not end with the value"), ("a: \"\\q\"", "“\\q” is not a known escape"), ("a: 1\na: 2", "“a” is there twice"),
        ("a: 1\n  b: 2", "unexpected indentation around “b: 2”"), ("a", "expected “key: value”, found “a”"),
        (String(repeating: " ", count: 201) + "a: 1", "nested too deeply"),
    ])
    func sentences(ofFile text: String, sentence: String) {
        func plain(_ text: String) -> String { text.filter { $0.isLetter || $0.isNumber || "“”\\&{}[]".contains($0) } }
        #expect { try SigmaImport.convertFile(text) } throws: {
            guard case SigmaImportError.malformed(let line, let reason) = $0 else { return false }
            return line == text.split(separator: "\n").count && plain(reason) == plain(sentence)
        }
    }

    @Test func whatIsNoFileOfRulesSaysWhy() {
        for (file, why) in [(Data(count: SigmaImport.maxBytes + 1), "The file is larger than 2 MB."), (Data([0x61, 0xFF]), "The file is not UTF-8 text."), (Data([0xEF, 0xBB, 0xBF, 0x0A]), "empty file"),
                            (Data(), "empty file"), (Data("# only".utf8), "not a Sigma rule: empty document")] {
            #expect { try SigmaImport.convertFile(file) } throws: { "\($0)" == why }
        }
    }
}
