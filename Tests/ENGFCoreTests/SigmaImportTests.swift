import Foundation
import Testing
@testable import ENGFCore

@Suite("Sigma import")
struct SigmaImportTests {
    private func converted(_ yaml: String) throws -> SigmaImportResult {
        let result = try SigmaImport.convert(yaml)
        #expect(!result.warnings.contains { $0.contains("malformed") })
        return result
    }

    private func clause(_ rules: [CustomAlertRule], _ field: CustomRuleField) -> CustomRuleClause? {
        rules.first?.clauses.first { $0.field == field }
    }

    @Test("A plain Sigma selection maps field by field, keeping Sigma's id and level")
    func plainSelection() throws {
        let result = try converted("""
        title: TLS on a non-standard port
        id: 9f1e0a2b-6c7d-4e8f-9a0b-1c2d3e4f5a6b
        status: experimental
        level: high
        description: |
          Two lines of prose
          that must not break the parser.
        logsource:
          category: proxy
        detection:
          selection:
            DestinationIp|cidr:
              - 10.0.0.0/8
              - 172.16.0.0/12
            DestinationPort: 8443
            Image|endswith: '\\curl.exe'
          condition: selection
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.count == 1)
        let imported = try #require(result.rules.first)
        #expect(imported.title == "TLS on a non-standard port")
        #expect(imported.severity == .warning)
        #expect(imported.sigmaID == "9f1e0a2b-6c7d-4e8f-9a0b-1c2d3e4f5a6b")
        #expect(imported.clauses.count == 3)
        #expect(clause([imported], .remoteIP)?.op == .cidr)
        #expect(clause([imported], .remoteIP)?.values == ["10.0.0.0/8", "172.16.0.0/12"])
        #expect(clause([imported], .remotePort)?.values == ["8443"])
        #expect(clause([imported], .processName)?.op == .equals)
        #expect(clause([imported], .processName)?.values == ["curl"])
        #expect(imported.validationProblem() == nil)
    }

    @Test("A list on one field is OR inside a single clause")
    func listIsOneAnyOfClause() throws {
        let result = try converted("""
        title: C2 domains
        level: critical
        detection:
          selection:
            QueryName|contains:
              - beacon
              - exfil
          condition: selection
        """)
        #expect(result.rules.count == 1)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.count == 1)
        #expect(clauses[0].field == .domainOrSNI)
        #expect(clauses[0].op == .contains)
        #expect(clauses[0].values == ["beacon", "exfil"])
        #expect(result.rules[0].severity == .critical)
    }

    @Test("`field|contains|all` becomes one AND clause per value")
    func allModifierIsAnd() throws {
        let result = try converted("""
        title: Encoded PowerShell
        detection:
          selection:
            Image|contains|all:
              - powershell
              - -enc
          condition: selection
        """)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.count == 2)
        #expect(clauses.allSatisfy { $0.field == .processName && $0.op == .contains })
        #expect(clauses.map(\.values) == [["powershell"], ["-enc"]])
    }

    @Test("startswith / endswith / gt / lt map to operators, not regexes")
    func modifiers() throws {
        let result = try converted("""
        title: Modifiers
        detection:
          selection:
            Image|startswith: cmd
            QueryName|endswith: .onion
            DestinationPort|gt: 1024
            DestinationPort|lt: 2000
          condition: selection
        """)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.map(\.op) == [.startsWith, .endsWith, .greaterThan, .lessThan])
        #expect(clauses.map(\.field) == [.processName, .domainOrSNI, .remotePort, .remotePort])
    }

    @Test("An unmapped field skips the whole selection and says so")
    func unmappedField() throws {
        let result = try converted("""
        title: Mimikatz command line
        detection:
          selection:
            DestinationIp: 203.0.113.7
            CommandLine|contains: mimikatz
          condition: selection
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("CommandLine") })
    }

    @Test("`|re` is reported, not translated into something else")
    func regexUnsupported() throws {
        let result = try converted("""
        title: Regex rule
        detection:
          selection:
            QueryName|re: ^[a-z]{8}\\.com$
          condition: selection
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("|re") })
    }

    @Test("`all of them` merges every selection into one rule")
    func allOfThem() throws {
        let result = try converted("""
        title: Merged
        detection:
          sel_a:
            DestinationIp: 203.0.113.7
          sel_b:
            DestinationPort: 4444
          condition: all of them
        """)
        #expect(result.rules.count == 1)
        let clauses = try #require(result.rules.first?.clauses)
        #expect(clauses.map(\.field) == [.remoteIP, .remotePort])
    }

    @Test("`1 of them` and a list selection both give one rule per selection")
    func oneOfThem() throws {
        let result = try converted("""
        title: Backdoor ports
        detection:
          selection:
            - DestinationPort: 4444
            - DestinationPort: 31337
          condition: 1 of them
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.count == 2)
        #expect(result.rules.compactMap { $0.clauses.first?.values.first } == ["4444", "31337"])
    }

    @Test("A rule with a negation or a timeframe is left out: without them it would match more", arguments: [
        ("selection and not filter", "", "“not”"), ("selection", "\n  timeframe: 5m", "timeframe"),
    ])
    func negationAndTimeframe(condition: String, timeframe: String, why: String) throws {
        let result = try converted("""
        title: With a filter
        detection:
          selection:
            DestinationIp: 203.0.113.7
          filter:
            DestinationPort: 443
          condition: \(condition)\(timeframe)
        """)
        #expect(result.rules.isEmpty && result.warnings.count == 1 && result.warnings.allSatisfy { $0.contains(why) })
    }

    @Test("count/near aggregation is refused with a reason")
    func aggregation() throws {
        let result = try converted("""
        title: Beacon count
        detection:
          selection:
            DestinationIp: 203.0.113.7
          condition: count(selection) > 5
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("aggregation") })
    }

    @Test("Level mapping: critical→critical, informational→info, absent→warning")
    func levels() throws {
        func severity(_ level: String) throws -> AlertSeverity {
            let yaml = """
            title: L
            \(level.isEmpty ? "" : "level: \(level)")
            detection:
              selection:
                DestinationIp: 203.0.113.7
              condition: selection
            """
            return try #require(try converted(yaml).rules.first?.severity)
        }
        #expect(try severity("critical") == .critical)
        #expect(try severity("medium") == .warning)
        #expect(try severity("informational") == .info)
        #expect(try severity("") == .warning)
    }

    @Test("An imported rule really matches the flow it describes")
    func endToEnd() throws {
        let result = try converted("""
        title: curl to a rare port
        level: high
        detection:
          selection:
            DestinationIp|cidr: 192.168.0.0/16
            ProcessName|contains: curl
            DestinationPort: 8443
          condition: selection
        """)
        var set = CustomAlertRuleSet(result.rules)
        let identity = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: CodeSigning(kind: .unsigned))
        let connection = Connection(app: identity,
                                    endpoint: Endpoint(host: nil, ip: "192.168.1.50", port: 8443, transport: .tcp),
                                    firstSeen: Date(timeIntervalSince1970: 1_800_000_000),
                                    verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        let hits = set.alerts(for: [connection])
        #expect(hits.count == 1)
        #expect(hits.first?.ruleTitle == "curl to a rare port")
        #expect(hits.first?.entity == "192.168.1.50")

        let other = Connection(app: identity,
                               endpoint: Endpoint(host: nil, ip: "8.8.8.8", port: 8443, transport: .udp),
                               firstSeen: Date(timeIntervalSince1970: 1_800_000_000),
                               verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "test"))
        let misses = set.alerts(for: [other])
        #expect(misses.isEmpty)
        #expect(set.rules.first?.hitCount == 1)
    }

    @Test("A value that is too long leaves its selection out and says so, it is not cut", arguments: [200, 201])
    func longValues(length: Int) throws {
        let long = String(repeating: "a", count: length)
        let result = try converted("""
        title: Long value
        detection:
          selection:
            QueryName|contains: \(long)
          condition: selection
        """)
        #expect(result.rules.first?.clauses.first?.values.first == (length == 200 ? long : nil))
        #expect(result.warnings.contains { $0.contains("longer than 200") } == (length > 200))
    }

    @Test("A rule that needs a selection eNGF cannot use is left out whole", arguments: [
        "a and b", "all of them", "a and missing", "a and all of x*", "a and b and c", "a or b", "1 of them", "a or missing",
    ])
    func lackingSelections(condition: String) throws {
        let result = try converted("""
        title: Two parts
        detection:
          a:
            DestinationPort: 4444
          b:
            CommandLine: evil
          c:
            Image: tool
          condition: \(condition)
        """)
        #expect(result.rules.isEmpty && result.warnings.count == 1)
    }

    private static let plain = "title: Marked\ndetection:\n  selection:\n    DestinationIp: 203.0.113.1\n  condition: selection\n"

    @Test("A byte order mark and lines ending as on Windows change nothing")
    func marksAndLineEnds() throws {
        let expected = try SigmaImport.convert(Self.plain).rules
        #expect(expected.map(\.title) == ["Marked"])
        for yaml in ["\u{FEFF}" + Self.plain, "\u{FEFF}---\n" + Self.plain, Self.plain.replacingOccurrences(of: "\n", with: "\r\n"),
                     "\u{FEFF}---\r\n" + Self.plain.replacingOccurrences(of: "\n", with: "\r\n")] {
            let result = try SigmaImport.convert(yaml)
            #expect(result.rules.map(\.title) == ["Marked"] && result.rules.map(\.clauses) == expected.map(\.clauses) && result.warnings.isEmpty)
        }
    }

    @Test("What is no text of rules says why")
    func files() throws {
        #expect(try CustomRuleFile.text(Data([0xEF, 0xBB, 0xBF]) + Data("a: é".utf8), upTo: 100) == "a: é")
        for (bytes, limit, why) in [([0x61, 0xFF], 100, "UTF-8"), ([0xFF, 0xFE, 0x61, 0x00], 100, "UTF-8"), ([], 100, "empty"), ([0xEF, 0xBB, 0xBF, 0x0A], 100, "empty"),
                                    ([UInt8](repeating: 0x61, count: 3 << 20), 2 << 20, "2 MB")] as [([UInt8], Int, String)] {
            #expect { try CustomRuleFile.text(Data(bytes), upTo: limit) } throws: { "\($0)".contains(why) }
        }
        for yaml in ["", " \n", "# only a comment"] { #expect(throws: SigmaImportError.self) { try SigmaImport.convertFile(yaml) } }
    }

    @Test("Unsupported YAML shapes fail loudly with a line number")
    func malformed() {
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("""
            title: Anchored
            x: &anchor
              a: 1
            detection:
              selection:
                DestinationIp: 1.2.3.4
              condition: selection
            """)
        }
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("title: Flow\ndetection: { selection: { DestinationIp: 1.2.3.4 } }")
        }
        #expect(throws: SigmaImportError.self) {
            _ = try SigmaImport.convert("")
        }
    }

    @Test("A name in the condition that the file lacks imports nothing in its place", arguments: ["1 of x*", "all of x*", "1 of x* or 1 of y*", "1 of x* or selection", "x"])
    func namesWithoutASelection(condition: String) throws {
        let result = try converted("""
        title: T
        detection:
          selection:
            DestinationPort: 22
          condition: \(condition)
        """)
        #expect(result.rules.isEmpty && result.warnings.contains { $0.contains("x") })
    }

    @Test("A file with thousands of rules is read up to a limit")
    func manyRules() throws {
        let one = "title: T\ndetection:\n  s:\n" + (0..<64).map { "    - DestinationPort: \($0)\n" }.joined() + "  condition: s\n---\n"
        let results = try SigmaImport.convertFile(String(repeating: one, count: 100))
        #expect(results.count == 17 && results.flatMap(\.rules).count == 1_024 && results.last?.warnings.count == 1)
    }

    @Test("A file too large, too long or nested too deeply is refused at its line, and the largest allowed takes little time")
    func bounds() throws {
        func refused(_ yaml: String) -> Int? {
            do { _ = try SigmaImport.convertFile(yaml); return nil } catch SigmaImportError.malformed(let line, let why) {
                #expect(["10000", "2000", "1024"].contains(why.filter(\.isNumber)) || why.contains("nested"))
                return line
            } catch SigmaImportError.unreadable(let why) { return why.contains("2 MB") ? 0 : -2 } catch { return -1 }
        }
        func nested(_ depth: Int) -> String { (0...depth).map { String(repeating: " ", count: $0) + "k:" }.joined(separator: "\n") }
        #expect(refused(nested(200)) == nil)
        #expect(refused(nested(201)) == 202)
        #expect(refused(nested(1_000)) == 202)
        #expect(refused("a: " + String(repeating: "x", count: 9_997)) == nil)
        #expect(refused("b: 1\na: " + String(repeating: "x", count: 9_998)) == 2)
        #expect(refused((0..<2_000).map { "k\($0): 1" }.joined(separator: "\n")) == nil)
        #expect(refused((0..<2_001).map { "k\($0): 1" }.joined(separator: "\n")) == 2_001)
        #expect(refused(Array(repeating: "a: 1", count: 1_024).joined(separator: "\n---\n")) == nil)
        #expect(refused(Array(repeating: "a: 1", count: 1_025).joined(separator: "\n---\n")) == 2_049)
        #expect(refused(String(repeating: "---\n", count: 400_000)) == -1)
        #expect(refused(String(repeating: "#\n", count: 1_048_577)) == 0)

        let selections = (0..<1_990).map { "  s\($0):\n" }.joined()
        for (condition, times) in [("all of * and ", 75), ("1 of them or ", 70), ("all of s1* and ", 65)] {
            let one = "detection:\n  condition: \(String(repeating: condition, count: times))s1\n\(selections)---\n"
            let results = try SigmaImport.convertFile(String(repeating: one, count: SigmaImport.maxBytes / one.utf8.count))
            #expect(results.count > 50 && results.allSatisfy { $0.rules.isEmpty && $0.warnings.count == 1 })
        }
    }

    @Test("A document without a detection block reports instead of inventing a rule")
    func noDetection() throws {
        let result = try SigmaImport.convert("""
        title: Just metadata
        status: test
        logsource:
          product: windows
        """)
        #expect(result.rules.isEmpty)
        #expect(result.warnings.contains { $0.contains("detection") })
    }

    @Test("A multi-document file converts each rule separately")
    func multiDocument() throws {
        let results = try SigmaImport.convertFile("""
        title: First
        detection:
          selection:
            DestinationIp: 203.0.113.1
          condition: selection
        ---
        title: Second
        detection:
          selection:
            DestinationPort: 4444
          condition: selection
        """)
        #expect(results.count == 2)
        #expect(results.map { $0.rules.first?.title } == ["First", "Second"])
    }

    @Test("Comments and blank lines do not become clauses")
    func comments() throws {
        let result = try converted("""
        # leading comment

        title: Commented   # trailing comment
        detection:
          # a selection
          selection:
            DestinationIp: 203.0.113.9   # inline
          condition: selection
        """)
        #expect(result.warnings.isEmpty)
        #expect(result.rules.first?.title == "Commented")
        #expect(result.rules.first?.clauses.first?.values == ["203.0.113.9"])
    }
}
