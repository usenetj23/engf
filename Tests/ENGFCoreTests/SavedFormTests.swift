import Foundation
import Testing
@testable import ENGFCore

@Suite struct SavedFormTests {
    static let cases = SavedForm.all.flatMap { form in SavedForm.Dates.allCases.map { (form, $0) } }

    static let sets: Set<String> = ["weekdays", "enabledGroupIDs", "enabledBlocklistIDs", "inspectionCatalogRules", "inspectionDropRules",
                                    "kinds", "linkFallbacks", "known", "dropSIDs"]

    static let pairs: Set<String> = ["listSchedules", "listGroupSchedules", "routeNetworks", "omittedEntries", "feedKeys", "aiKeys"]

    static let dictionaries: Set<String> = ["appNotes", "aiProviderModels", "threatIntelParkedKeys", "exitCountries", "known"]

    static let named: Set<String> = ["offenses", "marks", "baselines"]

    private static var realNumbers: Regex<(Substring, Substring)> {
        /"(createdAt|modifiedAt|lastMatchedAt|date|updatedAt|checkedAt|subscriptionInterval|chosenInterval|latitude|longitude|reportLastRun|learningUntil|learningReviewSince|alertsClearedAt|until|bootTime|deadline|dataLimitUntil|exitReadAt)":-?[0-9.]+e\+[0-9]+/
    }

    static func inOrder(_ data: Data) throws -> String { try #require(Tree(data)).inOrder.text }

    private static func unmarked(_ text: String) -> String { text.replacing(/"hasUnknownCondition":(true|false),/, with: "") }
    private static func unmarked(_ data: Data?) -> String? { data.map { unmarked(String(decoding: $0, as: UTF8.self)) } }

    @Test(arguments: cases) func randomItemsAreWrittenAsSwiftWritesThem(_ form: SavedForm, _ dates: SavedForm.Dates) throws {
        for seed in form.seeds(1500) {
            let saved = try form.random(RandomSetup(seed: UInt64(seed)), dates.encoder)
            let rust = try #require(form.rust(saved, dates), "seed \(seed): \(String(decoding: saved, as: UTF8.self))")
            #expect(try String(decoding: rust, as: UTF8.self) == Self.inOrder(#require(form.swift(saved, dates))), "seed \(seed)")
            #expect(form.rust(rust, dates) == rust, "seed \(seed), written twice")
            #expect(form.rust(rust, before: saved, dates) == rust, "seed \(seed), something in it is not known")
        }
    }

    @Test(arguments: cases) func whatALaterVersionAddedIsStillThere(_ form: SavedForm, _ dates: SavedForm.Dates) throws {
        for seed in form.seeds(1000) {
            let setup = RandomSetup(seed: UInt64(seed))
            let written = try #require(form.rust(form.random(setup, dates.encoder), dates))
            let tree = try #require(Tree(written))
            let later = Data((form.isNamed ? tree.withMoreInItems(setup) : tree.withMore(setup)).text.utf8)
            #expect(Self.unmarked(form.rust(later, dates)) == Self.unmarked(written), "seed \(seed)")
            #expect(try form.swift(later, dates).map(Self.inOrder).map(Self.unmarked) == Self.unmarked(written), "seed \(seed)")
            if form.isMany { continue }
            let kept = try #require(form.rust(written, before: later, dates))
            #expect(Self.unmarked(kept) == Self.unmarked(later), "seed \(seed)")
        }
    }

    @Test(arguments: cases) func damagedItemsAreReadOrRefusedAsSwiftDoes(_ form: SavedForm, _ dates: SavedForm.Dates) throws {
        var refused = 0, read = 0
        for seed in form.seeds(6000) {
            let setup = RandomSetup(seed: UInt64(seed))
            var tree = try #require(Tree(form.random(setup, dates.encoder)))
            for _ in 0...setup.number(below: 2) { tree = tree.damaged(setup) }
            let hasTime = form.name != "Blocklist" || tree["updatedAt"].map { $0.text != "null" } ?? false
            let text = tree.text
            let same = { (data: Data?) in
                try data.map { data in
                    let tree = try #require(Tree(data)).inOrder
                    return Self.unmarked((form.isMany ? tree.withoutAll("updatedAt") : tree.without(hasTime ? nil : "updatedAt")).text)
                }
            }
            let (swift, rust) = try (same(form.swift(Data(text.utf8), dates)), same(form.rust(Data(text.utf8), dates)))
            let isNamed = rust == nil && text.replacing(Self.realNumbers, with: "").contains(/[:\[,]-?[0-9.]+e\+/)
            #expect(swift == rust || isNamed, "seed \(seed): \(text)")
            if swift == nil { refused += 1 } else { read += 1 }
        }
        let enough = form.seeds(form.number > 10 ? 100 : 600).count
        #expect(refused > enough && read > enough, "\(refused) refused, \(read) read")
    }

    @Test func brokenTextIsRefusedAsSwiftDoes() throws {
        let form = SavedForm.all[4]
        let good = #"{"entries":[],"id":"11111111-1111-4111-8111-111111111111","name":"N"}"#
        let open = String(good.dropLast())
        func named(_ value: String) -> String { good.replacingOccurrences(of: "\"N\"", with: value) }
        var texts: [String] = ["", " ", "null", "[]", "{", "\(good) x", "\(good)\0", " \n\(good)\t", "\u{feff}\(good)", open, "\(open),}"]
        for later in [#""\q""#, "01", "\"\n\"", #""\ud800""#, "+1", ".5", "-.5", "-", "1.", "--1", "e5", #""\u12""#, #""\u12zz""#, #""\u""#, #"["\u12","b","c"]"#, #""\\u""#] { texts.append("\(open),\"later\":\(later)}") }
        texts.append(open + #","\ud800":1}"#)
        for name in [#""\ud800""#, #""\u017c\/\ud83d\ude00""#, #""\q""#, "\"N\",\"name\":7", "7,\"name\":\"N\""] { texts.append(named(name)) }
        texts.append(good.replacingOccurrences(of: "name", with: #"n\u0061me"#))
        for text in texts {
            #expect(form.rust(Data(text.utf8), .since1970) == form.swift(Data(text.utf8), .since1970), "\(text)")
        }
        var brokenLetter = Data("\(open),\"later\":\"".utf8)
        brokenLetter.append(0xff)
        brokenLetter.append(contentsOf: "\"}".utf8)
        let nested = String(repeating: "[", count: 200) + String(repeating: "]", count: 200)
        let deep = Data("\(open),\"later\":\(nested)}".utf8)
        for damaged in [brokenLetter, deep] {
            #expect(form.swift(damaged, .since1970) != nil && form.rust(damaged, .since1970) == nil)
        }
    }


    @Test func numbersAreWrittenAsFoundationWritesThem() throws {
        let setup = RandomSetup(seed: 1)
        var numbers: [Double] = [0, 1, 0.1, 1e-4, 9.999e-5, 1e15, 9_007_199_254_740_991, 9_007_199_254_740_992, 9_007_199_254_740_994, 1e16, 1e22, 5e-324, .greatestFiniteMagnitude]
        for _ in 0..<20_000 {
            let bits = Double(bitPattern: UInt64(bitPattern: Int64(setup.number(below: .max))) << 1 | UInt64(setup.number(below: 2)))
            numbers += [bits, Double(setup.number(below: 1 << 53)) / Double(1 << setup.number(below: 12)), Double(setup.number(below: 1 << 60)), Double(setup.number(below: 1 << 50)) / 1e18].filter(\.isFinite)
        }
        for number in numbers + numbers.map(-) {
            var list = Self.list
            list.chosenInterval = number
            let saved = try SavedForm.Dates.since1970.encoder.encode(list)
            #expect(SavedForm.all[7].rust(saved, .since1970) == saved, "\(number)")
        }
    }

    @Test func timesAreRoundedAsDateRoundsThem() throws {
        let setup = RandomSetup(seed: 2)
        var changed = 0
        for _ in 0..<20_000 {
            let time = Double(setup.number(below: 1 << 53)) / 4.5e6
            let saved = String(decoding: try JSONEncoder().encode([time]).dropFirst().dropLast(), as: UTF8.self)
            let item = Data(#"{"id":"\#(UUID())","name":"L","source":{"builtIn":{"version":1}},"updatedAt":\#(saved)}"#.utf8)
            for dates in SavedForm.Dates.allCases {
                let swift = SavedForm.all[7].swift(item, dates)
                #expect(swift == SavedForm.all[7].rust(item, dates), "\(time)")
                if dates == .since1970, let swift, !String(decoding: swift, as: UTF8.self).contains("\"updatedAt\":\(saved)}") { changed += 1 }
            }
        }
        #expect(changed > 0)
    }

    private static let list = Blocklist(name: "L", source: .builtIn(version: 1), updatedAt: Date(timeIntervalSince1970: 1_800_000_000))

    @Test func everyKnownFixtureReads() throws {
        let names = ["Rule": 0, "RuleGroup": 1, "AppGroup": 2, "Profile": 6, "Blocklist": 7]
        var count = 0
        for (name, json) in ModelFormatFixtures.json {
            guard let number = name.split(separator: ".").first.flatMap({ names[String($0)] }) else { continue }
            let (form, data) = (SavedForm.all[number], Data(json.utf8))
            #expect(form.rust(data, .since2001) == form.swift(data, .since2001), "\(name)")
            count += 1
        }
        #expect(count == 11)
    }

    @Test func addressesAreTakenAsURLTakesThem() throws {
        let setup = RandomSetup(seed: 3), form = SavedForm.all[7], encoder = JSONEncoder()
        func same(_ text: String) throws -> Bool? {
            let list = Data(#"{"id":"11111111-1111-4111-8111-111111111111","name":"L","source":{"remote":{"url":\#(String(decoding: try encoder.encode(text), as: UTF8.self))}},"updatedAt":1}"#.utf8)
            let swift = form.swift(list, .since1970)
            #expect(form.rust(list, .since1970) == swift, "\(text.debugDescription) is \(URL(string: text)?.absoluteString ?? "none")")
            if let swift { #expect(form.rust(swift, .since1970) == swift) }
            return swift != nil
        }
        let schemes = ["https://", "http://", "HTTPS://", "file://", "file:///", "ftp://", "https:/", "https:", "//", "", "/", "1a://", "a_b:", ":", "h+t-t.p://"]
        let hosts = ["a.example", "A.Example.", "xn--bcher-kva.example", "192.0.2.1", "[2001:db8::1]", "[::1", "[fe80::1%en0]", "[fe80::1%25en0]", "[]", "[z]", "a%20b", "a%zz", "a b", "a_b", "", "u@h", "u:p@h", "u:p:q@h", "u@v@h",
                     "u%zz:%@h", "a]", "x[::1]", "a!$&'()*+,;=b", "a^b", "a\\b"]
        let ports = ["", "", "", ":", ":443", ":99999", ":x", ":-1", ":1:2"]
        let paths = ["", "/", "/l.txt", "/a b", "/%41", "/%41%", "/%zz", "/a[b]", "/{x}|\\^`\"<>", "/ż😀", "/\n\u{7f}", "/a:b@c;d=(e)!*'$&+,~", "//x", "/%C5%BC", "\\x"]
        let ends = ["", "", "?", "?a=1&b=%20", "?a[]=b c", "?q?/x%", "#f", "#a#b", "?x#y?z", "# %zz", "?ż", "?a%2"]
        var taken = 0, refused = 0
        for _ in 0..<20_000 {
            let text = setup.oneOf(schemes) + setup.oneOf(hosts) + setup.oneOf(ports) + setup.oneOf(paths) + setup.oneOf(ends)
            let server = text.components(separatedBy: "//").dropFirst().first?.prefix { !"/?#".contains($0) } ?? ""
            guard server.utf8.allSatisfy({ $0 < 0x80 }) else { continue }
            if try same(text) == true { taken += 1 } else { refused += 1 }
        }
        let letters = Array("ab1:/?#[]@%.-_ 2f\\")
        for _ in 0..<40_000 { _ = try same(String((0...setup.number(below: 12)).map { _ in setup.oneOf(letters) })) }
        #expect(taken > 2000 && refused > 2000)
    }

    @Test func aServerInAnotherScriptIsKept() throws {
        let form = SavedForm.all[7]
        for text in ["https://żółw.example/l.txt", "http://u@例え.example:80/a?b"] {
            let list = Data(#"{"id":"11111111-1111-4111-8111-111111111111","name":"L","source":{"remote":{"url":"\#(text)"}},"updatedAt":1}"#.utf8)
            let rust = try #require(form.rust(list, .since1970)), swift = try #require(form.swift(list, .since1970))
            #expect(form.swift(rust, .since1970) == swift)
            #expect(form.rust(swift, .since1970) == swift)
        }
    }

    @Test func tagsAreWrittenAsSwiftWritesThem() throws {
        let setup = RandomSetup(seed: 4), form = SavedForm.all[2]
        func both(_ tag: String) throws -> (Data?, Data?) {
            let text = String(decoding: try JSONEncoder().encode([tag]), as: UTF8.self)
            let group = Data(#"{"id":"11111111-1111-4111-8111-111111111111","members":[],"name":"G","tags":\#(text)}"#.utf8)
            return (form.rust(group, .since1970), form.swift(group, .since1970))
        }
        let pieces = ["a", "B", "Ż", "ß", "İ", "Σ", "ς", "é", "e\u{301}", "👩‍👩‍👧", "🇵🇱", "가", "\u{1100}\u{1161}", "ก", "नि", " ", "\t", "\u{a0}", "\u{3000}", "\r\n", "\u{200d}", "\u{301}", "-"]
        for _ in 0..<20_000 {
            let (written, saved) = try both((0...setup.number(below: 79)).map { _ in setup.oneOf(pieces) }.joined())
            #expect(written != nil)
            #expect(form.rust(try #require(saved), .since1970) == saved)
            let tag = (0...setup.number(below: 39)).map { _ in setup.oneOf(pieces.dropLast(3)) }.joined() + "-"
            let (rust, swift) = try both(tag)
            #expect(rust == swift, "\(tag.unicodeScalars.map { String($0.value, radix: 16) })")
        }
        for tag in [String(repeating: "Ab c", count: 60), String(repeating: "x", count: 39) + "  y"] {
            let (rust, swift) = try both(tag)
            #expect(rust == swift)
        }
        let long = String(repeating: "ż", count: 41), (rust, swift) = try both(long)
        #expect(try #require(rust).count == swift.map { $0.count + 2 })
        #expect(form.rust(try #require(swift), .since1970) == swift)
    }

    @Test func sourcesOfOldListsReadAsSwiftReadsThem() {
        let moved = #"{"url":"https://feodotracker.abuse.ch/blocklist/?download=ipblocklist"}"#, other = #"{"url":"https://a.example/l"}"#
        let sources = [#"{"remote":\#(moved)}"#, #"{"subscribed":\#(moved)}"#, #"{"remote":\#(other)}"#, #"{"subscribed":\#(other)}"#, #"{"subscribed":\#(moved),"remote":\#(other)}"#,
                       #"{"subscribed":\#(other),"builtIn":{"version":2}}"#, #"{"builtIn":{"version":2},"imported":{"path":"/l"}}"#,
                       #"{"remote":\#(other),"imported":{"path":"/l"}}"#, #"{"subscribed":\#(other),"imported":{"path":"/l"},"remote":\#(other)}"#, #"{"later":{},"builtIn":{"version":2}}"#,
                       #"{"remote":null,"builtIn":{"version":2}}"#, #"{"remote":{},"builtIn":{"version":2}}"#, #"{"later":{}}"#, "{}", "7"]
        for source in sources {
            for etag in [#""e""#, "null"] {
                let list = Data(#"{"etag":\#(etag),"id":"\#(UUID())","lastModified":"m","name":"L","source":\#(source),"updatedAt":1}"#.utf8)
                #expect(SavedForm.all[7].rust(list, .since1970) == SavedForm.all[7].swift(list, .since1970), "\(source) \(etag)")
            }
        }
    }

    @Test func whatIsMissingReadsAsInSwift() throws {
        let id = #""id":"11111111-1111-4111-8111-111111111111""#
        let condition = #"{"app":{"kind":"any"},"port":{"any":{}},"server":{"kind":"any"},"transport":"any"}"#
        let smallest = [
            #"{"action":"allow","condition":\#(condition),"createdAt":1,"groupID":"11111111-1111-4111-8111-111111111111",\#(id),"isEnabled":true,"lifetime":{"kind":"forever"},"matchCount":0,"name":"","notes":"","sortOrder":0}"#,
            #"{"color":"red",\#(id),"isEnabled":true,"name":"G","sortOrder":0}"#,
            #"{\#(id),"members":[],"name":"G"}"#,
            #"{"entries":[],\#(id),"name":"H"}"#,
            #"{"entries":[],\#(id),"name":"P"}"#,
            #"{\#(id),"name":"S","weekdays":[],"windows":[]}"#,
            #"{"activatesOnEthernet":false,"autoSwitch":false,"enabledBlocklistIDs":[],"enabledGroupIDs":[],\#(id),"incomingDefault":"deny","isFallback":false,"mode":"alert","name":"P","sortOrder":0,"symbolName":"s","wifiNetworks":[]}"#,
            #"{\#(id),"name":"L","source":{"builtIn":{"version":1}},"updatedAt":1}"#,
            "{}",
        ]
        for (form, text) in zip(SavedForm.all, smallest) {
            let swift = try #require(try form.swift(Data(text.utf8), .since1970).map(Self.inOrder), "\(form.name)")
            #expect(form.rust(Data(text.utf8), .since1970).map { String(decoding: $0, as: UTF8.self) } == swift, "\(form.name)")
            var names: Set<String> = [], inside: Set<String> = []
            for seed in 0..<200 {
                guard case .object(let members)? = Tree(try form.random(RandomSetup(seed: UInt64(seed)), SavedForm.Dates.since1970.encoder)) else { continue }
                names.formUnion(members.map(\.name))
                if case .object(let members)? = members.first(where: { $0.name == "condition" })?.value { inside.formUnion(members.map(\.name)) }
            }
            let has = { (tree: Tree?, name: String) in tree?[name] != nil }
            let tree = try #require(Tree(Data(text.utf8)))
            func same(_ changed: String, _ name: String) {
                let changed = Data(changed.replacingOccurrences(of: "{,", with: "{").utf8)
                #expect(throws: Never.self) { try #expect(form.rust(changed, .since1970).map(Self.inOrder) == form.swift(changed, .since1970).map(Self.inOrder), "\(form.name).\(name)") }
            }
            for name in names where !has(tree, name) { same("\(text.dropLast()),\"\(name)\":null}", name) }
            for name in inside where !has(tree["condition"], name) {
                same(text.replacingOccurrences(of: #","transport":"any"}"#, with: #","transport":"any","\#(name)":null}"#), name)
            }
            #expect(names.count > 2)
        }
        for auth in ["{}", #"{"apiKey":"k"}"#, #"{"username":null}"#] {
            let list = Data(#"{"feedAuth":\#(auth),\#(id),"name":"L","source":{"builtIn":{"version":1}},"updatedAt":1}"#.utf8)
            let rust = SavedForm.all[7].rust(list, .since1970)
            #expect(rust == SavedForm.all[7].swift(list, .since1970) && rust.map { String(decoding: $0, as: UTF8.self).contains(#""username":"""#) } == true)
        }
        let rule = String(decoding: try #require(SavedForm.all[0].rust(Data(smallest[0].utf8), .since1970)), as: UTF8.self)
        #expect(rule.contains(#""direction":"outgoing""#) && rule.contains(#""verifiedOnly":false"#) && rule.contains(#""geo":{"any":{}}"#))
        #expect(rule.contains(#""interface":{"kind":"any"}"#) && rule.contains(#""isPriority":false"#) && rule.contains(#""isUnapproved":false"#))
    }

    @Test func numbersAndIDsNobodyWritesAreRefused() {
        let form = SavedForm.all[1]
        func group(_ order: String, _ end: String = "") -> Data {
            Data(#"{"color":"red","id":"11111111-1111-4111-8111-111111111111\#(end)","isEnabled":true,"name":"G","sortOrder":\#(order)}"#.utf8)
        }
        for data in [group("9007199254740993.0"), group("1e18"), group("1e-400"), group("1", #"\u0000"#)] {
            #expect(form.swift(data, .since1970) != nil && form.rust(data, .since1970) == nil)
        }
        for text in ["-9223372036854775809", "9223372036854775808", "5.e0", "9007199254740991.0", "-9223372036854775808", "9223372036854775807", "-1e3", "0e-400"] {
            #expect(form.rust(group(text), .since1970) == form.swift(group(text), .since1970), "\(text)")
        }
    }

    @Test func tagsInTwoSpellingsAreOne() {
        let form = SavedForm.all[2]
        for tags in [#""\u00e9","e\u0301","x""#, #""e\u0301","\u00e9""#, #""\uac00","\u1100\u1161""#, #""a\u0323\u0301","a\u0301\u0323""#] {
            let group = Data(#"{"id":"11111111-1111-4111-8111-111111111111","members":[],"name":"G","tags":[\#(tags)]}"#.utf8)
            #expect(form.rust(group, .since1970) == form.swift(group, .since1970), "\(tags)")
        }
    }

    @Test func aKeyInAnOldListIsNotWrittenAgain() throws {
        let old = Data(#"{"feedAuth":{"apiKey":"secret","username":"u"},"id":"\#(UUID())","name":"L","source":{"subscribed":{"url":"https://a.example/"}},"updatedAt":1}"#.utf8)
        let form = SavedForm.all[7]
        let read = try #require(form.rust(old, .since1970))
        #expect(read == form.swift(old, .since1970))
        #expect(!String(decoding: try #require(form.rust(read, before: old, .since1970)), as: UTF8.self).contains("secret"))
    }
}
