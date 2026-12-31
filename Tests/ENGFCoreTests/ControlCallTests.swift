import Foundation
import Testing
@testable import ENGFCore

@Suite("engfctl commands") struct ControlCallTests {
    private func call(_ line: String) -> ControlCall? {
        ControlRequest(arguments: line.split(separator: " ").map(String.init))?.call
    }

    @Test func aCallCrossesWithEverythingItHolds() throws {
        let parsed = try #require(call("rules edit abc123 --name=Hello --enabled off --json"))
        #expect(parsed == ControlCall(path: ["rules", "edit"], arguments: ["abc123"], options: ["name": ["Hello"], "enabled": ["off"]], json: true))
        #expect(call("log query --host a.example --host b.example --since 2h")?.options == ["host": ["a.example", "b.example"], "since": ["2h"]])
        #expect(call("rules show e\u{301}")?.arguments[0].utf8.elementsEqual("e\u{301}".utf8) == true)
    }

    @Test func aRefusedCallSaysWhy() {
        func problem(_ words: String...) -> String? {
            if case .failure(let problem) = ControlRequest.read(words) { problem.message } else { nil }
        }
        #expect(problem("rules", "list", "--nope", "x")?.hasPrefix("Unknown option --nope: engfctl rules list ") == true)
        #expect(problem("rules", "show") == "Wrong arguments: engfctl rules show <rule> [--json]")
        #expect(problem("nothing")?.hasPrefix("usage: engfctl status\n") == true && problem() == problem("nothing"))
        #expect(problem("log", "0") == problem("nothing"))
    }

    @Test func theAppChecksACallAgain() throws {
        for spec in ControlCatalog.specs where spec.access == .read && spec.path.count == 2 && spec.path[1] == "list" {
            #expect(try ControlCall(path: spec.path).checked().get() == spec)
        }
        for bad in [ControlCall(path: []), ControlCall(path: ["format", "disk"]), ControlCall(path: ["rules", "show"]), ControlCall(path: ["status"], arguments: ["x"]),
                    ControlCall(path: ["rules", "list"], options: ["evil": ["x"]]), ControlCall(path: ["rules", "list"], options: ["group": []]),
                    ControlCall(path: ["rules", "list"], options: ["group": ["a", "b"]])] {
            #expect(throws: ControlCall.Problem.self, "\(bad)") { try bad.checked().get() }
        }
    }

    @Test func theCatalogIsTheLibrarys() throws {
        #expect(ControlCatalog.specs.count > 60)
        #expect(ControlCatalog.spec(exactly: ["status"]) == ControlCommandSpec(path: ["status"], access: .read, takesFile: false, needsFile: false, mayLoosen: false))
        #expect(ControlCatalog.spec(exactly: ["log", "query"])?.access == .history)
        #expect(ControlCatalog.spec(exactly: ["rules", "add"]) == ControlCommandSpec(path: ["rules", "add"], access: .change, takesFile: true, needsFile: true, mayLoosen: true))
        #expect(ControlCatalog.spec(exactly: ["rules", "edit"]) == ControlCommandSpec(path: ["rules", "edit"], access: .change, takesFile: true, needsFile: false, mayLoosen: true))
        #expect(ControlCatalog.spec(exactly: ["resume"])?.mayLoosen == false)
        #expect(ControlCatalog.spec(exactly: ["rules"]) == nil && ControlCatalog.spec(exactly: []) == nil)
        #expect(ControlRequest(arguments: ["capture", "app", "x", String(CaptureSpec.maximumSeconds)])?.ttl == CaptureSpec.maximumSeconds)
        #expect(ControlRequest(arguments: ["capture", "app", "x", String(CaptureSpec.maximumSeconds + 1)]) == nil)
        #expect(ControlRequest(arguments: ["log", String(ControlRequest.maximumLogEntries)]) != nil && ControlRequest(arguments: ["log", String(ControlRequest.maximumLogEntries + 1)]) == nil)
        let most = ControlRequest.maximumTTL / 86_400
        #expect(ControlRequest(arguments: ["block", "a.example", "--ttl", "\(most)d"])?.ttl == ControlRequest.maximumTTL)
        #expect(ControlRequest(arguments: ["block", "a.example", "--ttl", "\(most + 1)d"]) == nil)
        for transport in TransportProtocol.allCases {
            let call = ControlCall(path: ["explain"], options: ["host": ["a.example"], "app": ["x"], "proto": [transport.rawValue]])
            #expect(try ExplainRequest.parse(call).get() == .whatIf(host: "a.example", app: "x", port: nil, transport: transport))
        }
    }

    @Test func theOldCommandsStillParseTheOldWay() {
        #expect(ControlRequest(arguments: ["rules", "list"]) == ControlRequest(command: .rulesList))
        #expect(ControlRequest(arguments: ["alerts", "list"]) == ControlRequest(command: .alertsList))
        #expect(ControlRequest(arguments: ["group", "off", "Work"]) == ControlRequest(command: .groupOff, target: "Work"))
        #expect(ControlRequest(arguments: ["profile", "list"]) == ControlRequest(command: .profilesList))
        #expect(ControlRequest(arguments: ["log", "20"]) == ControlRequest(command: .log, count: 20))
        #expect(ControlRequest(arguments: ["log", "0"]) == nil)
        #expect(ControlRequest(arguments: ["log", "stream"]) == ControlRequest(command: .log, after: LogStream.start))
        #expect(ControlRequest(arguments: ["restore", "/tmp/a/../b.json"]) == ControlRequest(command: .restore, target: "/tmp/b.json"))
        #expect(ControlRequest(arguments: ["capture", "app", "Mail"]) == ControlRequest(command: .captureApplication, target: "Mail"))
        #expect(ControlRequest(arguments: ["settings", "set", "mode", "deny"]) == ControlRequest(command: .settingsSet, target: "mode", value: "deny"))
    }

    @Test func theNewCommandsBecomeOperations() throws {
        let request = try #require(ControlRequest(arguments: ["rules", "list", "--json"]))
        #expect(request.command == .operation && request.call?.json == true)
        #expect(ControlRequest(arguments: ["settings", "get"])?.command == .operation)
        let data = try JSONEncoder().encode(request)
        #expect(try JSONDecoder().decode(ControlRequest.self, from: data) == request)
    }

    @Test func aFileOptionIsOnlyForCommandsThatTakeOne() {
        #expect(call("rules add --file x.json") != nil)
        #expect(call("rules import --file -") != nil)
        #expect(call("rules list --file x.json") == nil)
    }

    @Test func readingAPayloadIsBounded() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("engfctl-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: url) }
        try Data(#"{"action":"deny"}"#.utf8).write(to: url)
        #expect(try ControlClient.readPayload(url.path) == #"{"action":"deny"}"#)
        try Data(repeating: 0x61, count: RulePaste.maxBytes + 1).write(to: url)
        #expect(throws: (any Error).self) { try ControlClient.readPayload(url.path) }
        #expect(throws: (any Error).self) { try ControlClient.readPayload("/nonexistent/file.json") }
        #expect(throws: (any Error).self) { try ControlClient.readPayload(nil) }
    }

    @Test func exitCodesAreDistinct() {
        let codes = [ControlExit.success, ControlExit.failed, ControlExit.usage, ControlExit.notFound, ControlExit.unavailable, ControlExit.refused]
        #expect(Set(codes).count == codes.count)
        #expect(ControlExit.usage == 64 && ControlExit.refused == 77)
        let response = ControlResponse(ok: false, output: "x", exit: ControlExit.refused)
        #expect((try? JSONDecoder().decode(ControlResponse.self, from: JSONEncoder().encode(response)))?.exit == 77)
    }
}

@Suite("engfctl output, values and settings") struct ControlOutputTests {
    @Test func aTableIsTabSeparatedWithoutAHeaderOrAJSONArrayOfObjects() throws {
        let rows: [[ControlValue]] = [[.text("a\tb"), .flag(true), .number(3), .list([.text("x"), .text("y")]), .none]]
        #expect(ControlOutput.table(columns: ["n", "f", "c", "l", "z"], rows: rows, json: false) == "a b\tyes\t3\tx,y\t")
        let json = ControlOutput.table(columns: ["n", "f", "c", "l", "z"], rows: rows, json: true)
        let objects = try #require(try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [[String: Any]])
        #expect(objects.count == 1 && objects[0]["n"] as? String == "a\tb" && objects[0]["f"] as? Bool == true)
        #expect(objects[0]["c"] as? Int == 3 && objects[0]["l"] as? [String] == ["x", "y"] && objects[0]["z"] is NSNull)
        #expect(ControlOutput.table(columns: ["a"], rows: [], json: true) == "[]")
        #expect(ControlOutput.table(columns: ["a"], rows: [], json: false).isEmpty)
    }

    @Test func aRecordIsNameValueLinesOrAnObject() throws {
        let fields: [(String, ControlValue)] = [("name", .text("Work")), ("on", .flag(false))]
        #expect(ControlOutput.record(fields, json: false) == "name\tWork\non\tno")
        let object = try #require(try JSONSerialization.jsonObject(with: Data(ControlOutput.record(fields, json: true).utf8)) as? [String: Any])
        #expect(object["name"] as? String == "Work" && object["on"] as? Bool == false)
        let first = ControlOutput.record(fields, json: true)
        let second = ControlOutput.record(fields, json: true)
        #expect(first == second, "stable key order")
    }

    @Test func valuesFromJSONKeepTheirKinds() {
        #expect(ControlValue(json: true) == .flag(true) && ControlValue(json: 5) == .number(5) && ControlValue(json: "s") == .text("s"))
        #expect(ControlValue(json: ["a": [1, 2]]) == .object(["a": .list([.number(1), .number(2)])]))
    }

    @Test func secretsAreOnlySetOrNotSetAndURLsLoseTheirTokens() {
        #expect(ControlMask.secret("abc123") == "set" && ControlMask.secret("") == "not set")
        #expect(ControlMask.url("https://user:pass@dns.example/dns-query?token=abc") == "https://dns.example")
        #expect(ControlMask.url("") == "not set" && ControlMask.url("not a url") == "set")
        var settings = AppSettings()
        settings.threatIntelAPIKey = "SECRET-KEY-VALUE"
        settings.webhookURL = "https://hooks.example/services/T000/B000/XXXX"
        settings.dnsUpstreamURL = "https://dns.example/dns-query?key=SECRET"
        for setting in ControlSetting.all {
            let shown = ControlOutput.record([(setting.name, setting.value(in: settings))], json: true)
            #expect(!shown.contains("SECRET") && !shown.contains("XXXX"), "\(setting.name) leaked")
        }
        #expect(ControlSetting.named("threat-intel-key")?.value(in: settings) == .text("set"))
    }

    @Test func secretsAndReadOnlySettingsCannotBeSet() {
        let settings = AppSettings()
        for name in ["threat-intel-key", "shodan-key", "censys-token", "urlscan-key", "webhook-url", "dns-upstream"] {
            guard let setting = ControlSetting.named(name) else { Issue.record("\(name) missing"); continue }
            #expect(!setting.isWritable)
            #expect(setting.applying("x", to: settings) == .failure(.init(message: "\(name) cannot be changed from the command line.")))
        }
    }

    @Test func nothingThatGuardsAccessToEngfIsInTheAllowlist() {
        let names = Set(ControlSetting.all.map(\.name))
        for forbidden in ["command-line-enabled", "command-line-may-change", "settings-editing-protected", "lock-after-minutes",
                          "lock-hides-content", "shortcuts-may-lower-protection", "shortcuts-may-read-connections", "capture-access-mode"] {
            #expect(!names.contains(forbidden))
        }
        #expect(names.count == ControlSetting.all.count)
    }

    @Test func settingsValidateTheirValues() throws {
        let settings = AppSettings()
        let flag = try #require(ControlSetting.named("show-alerts"))
        let on = try flag.applying("off", to: settings).get()
        #expect(on.showAlerts == false)
        #expect(flag.applying("yes", to: settings) == .failure(.init(message: "show-alerts takes on or off.")))
        let days = try #require(ControlSetting.named("history-retention-days"))
        #expect(try days.applying("30", to: settings).get().historyRetentionDays == 30)
        for bad in ["0", "-1", "99999", "abc", "", "1.5", "1234567"] { #expect((try? days.applying(bad, to: settings).get()) == nil, "\(bad) accepted") }
    }

    @Test func durationsDaysAndWindowsAreChecked() {
        #expect(ControlValues.seconds("30m", maximum: 86_400) == 1_800 && ControlValues.seconds("24h", maximum: 86_400) == 86_400)
        #expect(ControlValues.seconds("25h", maximum: 86_400) == nil && ControlValues.seconds("0m", maximum: 86_400) == nil)
        #expect(ControlValues.seconds("m", maximum: 86_400) == nil && ControlValues.seconds("5", maximum: 86_400) == nil)
        #expect(ControlValues.seconds("-5m", maximum: 86_400) == nil)
        #expect(ControlValues.weekdays("mon,Tue,sat") == [2, 3, 7] && ControlValues.weekdays("all") == [] && ControlValues.weekdays("funday") == nil)
        #expect(ControlValues.weekdayText([2, 3]) == "mon,tue" && ControlValues.weekdayText([]) == "all")
        #expect(ControlValues.windows("08:00-17:00,22:00-06:00") == [.init(start: 480, end: 1_020), .init(start: 1_320, end: 360)])
        for bad in ["8-17", "08:00-08:00", "25:00-26:00", "08:60-09:00", "08:00", "08:00-09:00-10:00"] { #expect(ControlValues.windows(bad) == nil) }
        #expect(ControlValues.windowText(.init(start: 1_320, end: 360)) == "22:00-06:00")
        #expect(ControlValues.flag("on") == true && ControlValues.flag("off") == false && ControlValues.flag("ON") == nil)
    }
}
