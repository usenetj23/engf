import Foundation
import Testing
@testable import ENGFCore

@Suite struct SettingsRecordTests {
    private static let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../rust/src/saved/settings_recorded.txt").standardizedFileURL

    private static let chosen: [String: (String, String)] = {
        let app = ##"{"identifyBy":"signature","letter":"A","name":"A","tileHex":"#8E8E93"}"##
        let access = (#"[{"allow":false,"id":"11111111-1111-4111-8111-111111111111","path":"/a"},{"allow":true,"id":"11111111-1111-4111-8111-111111111112","path":"/b"}]"#,
                      #"[{"allow":true,"id":"11111111-1111-4111-8111-111111111113","path":"/a"},{"allow":false,"id":"11111111-1111-4111-8111-111111111114","path":"/c"}]"#)
        return ["captureAccessRules": access, "secretAccessRules": access, "encryptionRules": access, "envFileRules": access,
                "connectionRates": (#"{"blockMinutes":1,"detectsScans":true,"maxConnections":10,"mode":"warn","windowSeconds":10}"#, #"{"blockMinutes":2,"detectsScans":false,"maxConnections":20,"mode":"block","windowSeconds":30}"#),
                "inspectionCatalogRules": ("[1,1000001]", "[2,1000001]"), "inspectionDropRules": ("[1,3]", "[2,3]"), "inspectionCatalogRevision": ("2", "9"),
                "launchRules": (#"[{"allow":false,"id":"11111111-1111-4111-8111-111111111111","kind":"team","name":"A","value":"A"},{"allow":true,"id":"11111111-1111-4111-8111-111111111112","kind":"team","name":"B","value":"B"}]"#,
                                #"[{"allow":true,"id":"11111111-1111-4111-8111-111111111113","kind":"team","name":"A","value":"A"},{"allow":false,"id":"11111111-1111-4111-8111-111111111114","kind":"team","name":"C","value":"C"}]"#),
                "dnsBlockedSuffixes": (#"["a","b"]"#, #"["c","b"]"#), "dnsBlockedTypes": ("[1,2]", "[3,2]"),
                "appLimits": (#"[{"app":\#(app),"appID":"a","dailyBytes":1,"liftedDay":5}]"#, #"[{"app":\#(app),"appID":"a","dailyBytes":2}]"#)]
    }()

    private static func read(_ text: String) -> AppSettings? { try? SavedForm.Dates.since2001.decoder.decode(AppSettings.self, from: Data(text.utf8)) }

    private static func members(_ settings: AppSettings) throws -> [String: String] {
        guard case .object(let members)? = Tree(try SavedForm.Dates.since2001.encoder.encode(settings)) else { return [:] }
        return Dictionary(uniqueKeysWithValues: members.map { name, value in
            guard case .object(let one) = Tree.object([(name, value)]).inOrder else { return (name, "") }
            return (name, one[0].value.text)
        })
    }

    private static func lines() throws -> [String] {
        let standard = try members(AppSettings())
        let random = try (0..<60).map { try members(RandomSetup(seed: UInt64($0)).item(AppSettings.self)) }
        let settings = try Mirror(reflecting: AppSettings()).children.compactMap(\.label).map { name in
            let found = Set(random.compactMap { $0[name] }).subtracting(["[]", "{}", "\"\""]).sorted { ($0.utf8.count, $0) < ($1.utf8.count, $1) }
            let (a, b) = try chosen[name] ?? (try #require(found.first, "\(name)"), try #require(found.dropFirst().first, "\(name)"))
            let (one, other) = (try #require(read("{\"\(name)\":\(a)}"), "\(name)"), try #require(read("{\"\(name)\":\(b)}"), "\(name)"))
            let word = { (settings: AppSettings) in
                let value = try members(settings)[name]
                return value == nil ? "-" : value == a ? "A" : value == b ? "B" : value!
            }
            let lenient = try [#"{"later":1}"#, #""later""#, "[{}]"].map { value in
                try read("{\"\(name)\":\(value)}").map { try members($0)[name] == standard[name] ? "default" : "taken" } ?? "refused"
            }
            return try (["setting", name, standard[name] ?? "-"] + lenient + [a, b, word(one), word(other), word(one.keepingLocal(from: other)), word(other.keepingLocal(from: one)),
                                                                                word(one.forSharing), word(other.forSharing), word(other.takingEverything(from: one)), word(one.takingEverything(from: other))]).joined(separator: "\t")
        }
        let forms = try SettingsTableTests.earlierAndLaterForms.map { text in
            guard let settings = read("{\(text)}") else { return "form\t\(text)\trefused" }
            let other = try members(settings), names = Set(other.keys).union(standard.keys).sorted()
            return "form\t\(text)\t{" + names.filter { other[$0] != standard[$0] }.map { "\"\($0)\":\(other[$0] ?? "null")" }.joined(separator: ",") + "}"
        }
        return settings + forms
    }

    @Test func theRecordIsWhatSwiftDoes() throws {
        let lines = try Self.lines()
        if ProcessInfo.processInfo.environment["ENGF_RECORD_SETTINGS"] != nil { try Data((lines.joined(separator: "\n") + "\n").utf8).write(to: Self.file) }
        let recorded = try String(contentsOf: Self.file, encoding: .utf8).split(separator: "\n").map(String.init)
        #expect(recorded.count == lines.count)
        for (recorded, line) in zip(recorded, lines) where recorded != line { Issue.record("recorded: \(recorded)\nnow: \(line)") }
    }
}
