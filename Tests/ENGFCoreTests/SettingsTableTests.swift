import ENGFRust
import Foundation
import Testing
@testable import ENGFCore

@Suite struct SettingsTableTests {
    private static let classes: [String: Set<String>] = {
        let lines = String(decoding: WireReader.filled(room: 16_384) { engf_settings_classes($0, $1) }, as: UTF8.self).split(separator: "\n")
        return lines.reduce(into: [:]) { classes, line in
            let words = line.split(separator: " ").map(String.init)
            classes[words[0], default: []].insert(words[1])
        }
    }()

    private static func names(_ classes: String...) -> Set<String> { classes.reduce(into: []) { $0.formUnion(Self.classes[$1] ?? []) } }

    @Test func everySettingHasTheClassItHasInSwift() {
        let all = Self.classes.values.reduce(into: Set<String>()) { $0.formUnion($1) }
        #expect(all == Set(Mirror(reflecting: AppSettings()).children.compactMap(\.label)))
        #expect(all.count == Self.classes.values.map(\.count).reduce(0, +), "one class each")
        #expect(Self.names("Travels") == SettingsClassificationTests.allowedToTravel)
        #expect(Self.names("Stays", "OnlyHere", "Key") == SettingsClassificationTests.keptLocal)
        #expect(Self.names("On", "Off", "Union", "Joined", "Rates", "Denied") == SettingsClassificationTests.stricterWins)
    }

    @Test func theKeysAreThoseOfTheKeychain() throws {
        var settings = AppSettings()
        settings.threatIntelBackups = [ThreatIntelAccount(provider: .otx)]
        settings.threatIntelParkedKeys = ["otx": ""]
        var filled = settings
        filled.replaceSecrets { _, _ in "k" }
        let fields = { (settings: AppSettings) in Dictionary(uniqueKeysWithValues: Mirror(reflecting: settings).children.map { ($0.label ?? "", "\($0.value)") }) }
        let (before, after) = (fields(settings), fields(filled))
        let changed = Set(after.filter { before[$0.key] != $0.value }.keys).subtracting(SavedFormTests.sets)
        #expect(Self.names("Key") == changed)
    }

    private enum How: UInt8, CaseIterable { case restored, shared, everything }

    private static func differences(_ rust: Data?, _ swift: Data?) -> [String] {
        guard let rust, let swift else { return rust == swift ? [] : [rust == nil ? "Rust refuses" : "Swift refuses"] }
        guard case .object(let ours)? = Tree(rust), case .object(let theirs)? = Tree(swift) else { return ["no object"] }
        let lines = { (members: [(name: String, value: Tree)]) in Set(members.map { Tree.object([$0]).inOrder.text }) }
        return lines(ours).symmetricDifference(lines(theirs)).sorted()
    }

    private static func rust(_ how: How, file: AppSettings, local: AppSettings, _ dates: SavedForm.Dates) throws -> String {
        let (file, local) = ([UInt8](try dates.encoder.encode(file)), [UInt8](try dates.encoder.encode(local)))
        let bytes = file.withUnsafeBufferPointer { file in
            local.withUnsafeBufferPointer { local in
                WireReader.filled(room: 16_384) {
                    engf_settings_together(how.rawValue, dates == .since1970, file.baseAddress, file.count, local.baseAddress, local.count, $0, $1)
                }
            }
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    private static func swift(_ how: How, file: AppSettings, local: AppSettings, _ dates: SavedForm.Dates) throws -> String {
        let saved = { (settings: AppSettings) in try dates.decoder.decode(AppSettings.self, from: dates.encoder.encode(settings)) }
        let (file, local) = (try saved(file), try saved(local))
        let result = switch how {
        case .restored: file.oldKeepingLocal(from: local)
        case .shared: file.oldForSharing
        case .everything: local.oldTakingEverything(from: file)
        }
        return try SavedFormTests.inOrder(dates.encoder.encode(result))
    }

    private static let decidedAnew: Set<String> = ["webhookURL", "callModeOn", "callModeApps", "dnsBlockedSuffixes", "dnsBlockedTypes", "dnsSinkholeBlocklists",
                                                   "defaultAlertScope", "defaultAlertRemember", "newAppReportDays"]

    private static func same(_ text: String) -> String {
        guard case .object(let members)? = Tree(Data(text.utf8)) else { return text }
        return Tree.object(members.filter { !decidedAnew.contains($0.name) }).text
    }

    private static func check(file: AppSettings, local: AppSettings, _ name: String) throws {
        var (file, local) = (file, local)
        (file.launchRules, local.launchRules) = ([], [])
        for how in How.allCases {
            for dates in SavedForm.Dates.allCases {
                let ours = same(try rust(how, file: file, local: local, dates)), theirs = same(try swift(how, file: file, local: local, dates))
                let same = ours == theirs
                #expect(same, "\(name) \(how) \(dates): \(differences(Data(ours.utf8), Data(theirs.utf8)))")
            }
        }
    }

    @Test func randomSettingsAreRestoredAndSharedAsInSwift() throws {
        for seed in 0..<500 {
            let setup = RandomSetup(seed: UInt64(seed))
            var file = try setup.item(AppSettings.self)
            let local = try setup.item(AppSettings.self)
            if seed.isMultiple(of: 2) {
                func mixed(_ theirs: [CaptureAccessRule], _ mine: [CaptureAccessRule]) -> [CaptureAccessRule] {
                    theirs + mine.map { CaptureAccessRule(signingID: $0.signingID, teamID: $0.teamID, path: $0.path, allow: setup.number(below: 2) == 0, place: setup.number(below: 3) == 0 ? "/p" : $0.place) }
                }
                file.captureAccessRules = mixed(file.captureAccessRules, local.captureAccessRules)
                file.secretAccessRules = mixed(file.secretAccessRules, local.secretAccessRules)
                file.encryptionRules = mixed(file.encryptionRules, local.encryptionRules)
                file.envFileRules = mixed(file.envFileRules, local.envFileRules)
                file.appLimits += local.appLimits.map { var limit = $0; limit.liftedDay = setup.number(below: 2) == 0 ? nil : 1; return limit }
            }
            try Self.check(file: file, local: local, "seed \(seed)")
        }
    }

    @Test func theRoomForAccessRulesIsSharedAsInSwift() throws {
        func rules(_ count: Int, _ length: Int, _ name: String, allow: Bool = false) -> [CaptureAccessRule] {
            (0..<count).map { CaptureAccessRule(path: "/\(name)/\($0)/" + String(repeating: $0.isMultiple(of: 3) ? "\u{1}" : "/", count: length), allow: allow) }
        }
        let limit = CaptureAccessConfig.maximumRules
        for (mine, theirs, length) in [(1, limit, 0), (limit, 3, 0), (limit + 1, 3, 0), (0, limit + 5, 0), (3, limit, 1000), (400, 300, 700), (400, 3, 2000)] {
            var (file, local) = (AppSettings(), AppSettings())
            local.captureAccessRules = rules(mine, length, "mine")
            local.launchAllowances = [LaunchAllowance(kind: .file, value: "/a", name: "ż/")]
            file.secretAccessRules = rules(theirs, length, "theirs")
            file.envFileRules = rules(theirs, length / 2, "env") + rules(2, 0, "allowed", allow: true)
            file.encryptionRules = rules(theirs / 2, length, "encryption")
            file.captureAccessRules = rules(theirs, 0, "capture")
            try Self.check(file: file, local: local, "\(mine) \(theirs) \(length)")
        }
    }

    @Test func aProgramInTwoSpellingsIsOne() throws {
        var (file, local) = (AppSettings(), AppSettings())
        local.secretAccessRules = [CaptureAccessRule(path: "/caf\u{e9}", allow: true)]
        file.secretAccessRules = [CaptureAccessRule(path: "/cafe\u{301}", allow: false)]
        local.appLimits = [AppLimit(appID: "\u{e9}", app: AppRef(name: "A"), liftedDay: 5)]
        file.appLimits = [AppLimit(appID: "e\u{301}", app: AppRef(name: "A"))]
        try Self.check(file: file, local: local, "spelling")
        #expect(file.keepingLocal(from: local).secretAccessRules.count == 1)
    }

    static let earlierAndLaterForms: [String] = {
        let widget = #"{"figure":"rules","size":"small"}"#, tiles = #"["rules","rules","gauges"]"#
        return [
            #""menuBarDisplay":"rates""#, #""menuBarDisplay":"blocked","showNetworkSpeed":true"#, #""showNetworkSpeed":true"#, #""showNetworkSpeed":1"#, #""menuBarDisplay":7"#,
            #""menuBarDisplay":7,"menuBarItem":{}"#, #""menuBarDisplay":"rates","menuBarItem":null"#, #""menuBarItem":7"#, #""menuBarItem":{"speed":1}"#,
            #""menuBarItem":{"graph":"area","icon":7,"updateSeconds":3}"#, #""menuBarItem":{"updateSeconds":"5"}"#, #""menuBarItem":{"updateSeconds":30}"#,
            #""menuBarFigures":["rules","traffic","denied"]"#, #""menuBarFigures":\#(tiles)"#, #""menuBarFigures":["rules","traffic"]"#, #""menuBarFigures":["rules","traffic","later"]"#,
            #""menuBarFigures":\#(tiles),"menuBarWidgets":{"items":[]}"#, #""menuBarFigures":\#(tiles),"menuBarWidgets":7"#, #""menuBarFigures":\#(tiles),"menuBarWidgets":null"#,
            #""menuBarFigures":\#(tiles),"menuBarWidgets":{"items":[{"figure":"denied","size":"large"},{"figure":"traffic","size":"small"},{"figure":"dnsEncryption","size":"small"}]}"#,
            #""menuBarWidgets":{"items":[\#(widget),{"figure":"later","size":"small"},7,\#(widget),{"figure":"gauges","size":"small"},{"figure":"rate"},{"figure":"sent","size":"huge"}]}"#,
            #""menuBarSections":{"items":[{"section":"link","isEnabled":true},{"section":"later","isEnabled":true},7,{"section":"link","isEnabled":false}]}"#,
            #""menuBarSections":{"items":[7]}"#, #""menuBarSections":{"items":7}"#, #""menuBarSections":{}"#, #""menuBarSections":[]"#, #""menuBarSections":{"items":[]}"#,
            #""inspectionCatalogRules":[1000001,1000002,1000003,1000004,1000005,1000016,1000020]"#, #""inspectionCatalogRules":[1000001]"#,
            #""inspectionCatalogRules":[1000001,1000002,1000003,1000004,1000005,1000016,1000020],"inspectionCatalogRevision":null"#, #""inspectionCatalogRevision":"x""#, #""inspectionCatalogRevision":9"#,
            #""revertSeconds":29"#, #""revertSeconds":119"#, #""revertSeconds":9999"#, #""revertSeconds":"x""#, #""dataLimitWarningPercent":3"#, #""dataLimitWarningPercent":99"#, #""evidenceRetentionDays":0"#,
            #""evidenceRetentionDays":31"#, #""connectionRates":{"mode":"later","maxConnections":1,"windowSeconds":61,"blockMinutes":99999}"#, #""connectionRates":{"maxConnections":"x"}"#,
            #""appearance":"sepia""#, #""captureAccessMode":"later""#, #""captureAccessRules":[7]"#, #""launchRules":[{"kind":"later"}]"#, #""threatIntelParkedKeys":7"#, #""reportSchedule":"hourly""#,
            #""showAlerts":7"#, #""defaultAlertScope":"within:A.Example.""#, #""defaultAlertScope":"within:example""#, #""defaultAlertScope":"within:""#, #""defaultAlertScope":"within:a b.c""#,
            #""defaultAlertScope":"group:11111111-1111-4111-8111-11111111111a""#, #""defaultAlertScope":"group:x""#, #""defaultAlertScope":"later""#,
            #""appNotes":{"b":"1","a":"2","b":"3","B":"4","ż":"5","Z":"6","a10":"7","a9":"8"}"#, #""appNotes":{"a":7}"#, #""aiProviderModels":[]"#, #""pinnedHomeLocation":{"latitude":1}"#,
        ] + ["", "AA==", "AB==", "AAA=", "AAB=", "AAAA", "A", "AA", "AA=", "A===", "AA==AA==", "A A=", "AA-_", "AA\\n==", "AAAAA===", "==", "====", "========", "====AAAA"].map { #""reportFolderBookmark":"\#($0)""# }
    }()

    @Test func earlierAndLaterFormsReadAsInSwift() throws {
        let form = SavedForm.all[8]
        for text in Self.earlierAndLaterForms {
            let data = Data("{\(text)}".utf8)
            let (rust, swift) = (form.rust(data, .since2001), form.swift(data, .since2001))
            #expect(Self.differences(rust, swift) == [], "\(text)")
        }
    }

    @Test func everySettingIsAsLenientAsInSwift() {
        let form = SavedForm.all[8]
        var refused = 0
        for name in Mirror(reflecting: AppSettings()).children.compactMap(\.label) {
            for value in [#"{"later":1}"#, #""later""#, "[{}]"] {
                let data = Data("{\"\(name)\":\(value)}".utf8)
                let (rust, swift) = (form.rust(data, .since2001), form.swift(data, .since2001))
                #expect(Self.differences(rust, swift) == [], "\(name) \(value)")
                if swift == nil { refused += 1 }
            }
        }
        #expect(refused > 300)
    }

    @Test func whatALaterVersionSavedIsKeptAndNotTaken() throws {
        let form = SavedForm.all[8]
        let later = Data(#"{"captureAccessMode":"later","laterSwitch":true,"menuBarItem":{"graph":"area"},"menuBarSections":{"items":[{"isEnabled":true,"section":"later"}]}}"#.utf8)
        let read = try #require(form.rust(later, .since2001))
        let kept = String(decoding: try #require(form.rust(read, before: later, .since2001)), as: UTF8.self)
        for part in [#""captureAccessMode":"later""#, #""laterSwitch":true"#, #""graph":"area""#, #""section":"later""#] { #expect(kept.contains(part), "\(part)") }
        var set = try JSONDecoder().decode(AppSettings.self, from: read)
        set.captureAccessMode = .enforce
        let changed = String(decoding: try #require(form.rust(SavedForm.Dates.since2001.encoder.encode(set), before: later, .since2001)), as: UTF8.self)
        #expect(changed.contains(#""captureAccessMode":"enforce""#) && changed.contains("laterSwitch"))
        let empty = [UInt8]("{}".utf8), file = [UInt8](later)
        for how in How.allCases {
            let result = WireReader.filled { out, room in engf_settings_together(how.rawValue, false, file, file.count, empty, empty.count, out, room) }
            #expect(!result.isEmpty && !String(decoding: result, as: UTF8.self).contains("later"), "\(how)")
        }
    }
}
