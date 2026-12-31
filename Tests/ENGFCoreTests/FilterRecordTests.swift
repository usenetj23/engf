import Foundation
import Testing
@testable import ENGFCore

@Suite struct FilterRecordTests {
    private static let file = URL(filePath: #filePath).deletingLastPathComponent().appending(path: "../../rust/src/filter/recorded.txt").standardizedFileURL

    private struct Case {
        let name: String, configuration: FilterConfiguration
        var now = FilterForm.Now()
        var contents: [ConfigurationUpdate.Content] = []
    }

    private static func id(_ number: Int) -> UUID { UUID(uuidString: "0000000\(number)-1111-4111-8111-111111111111")! }
    private static func time(_ seconds: Double) -> Date { Date(timeIntervalSinceReferenceDate: seconds) }

    private static func cases() throws -> [Case] {
        let group = RuleGroup(id: id(1), name: "G"), open = Schedule(id: id(2), name: "S", weekdays: [2, 7], windows: [.init(start: 60, end: 90)])
        func rule(_ action: RuleAction = .deny, _ change: (inout Rule) -> Void = { _ in }) -> Rule {
            var rule = Rule(id: id(3), action: action, condition: RuleCondition(), createdAt: time(5.5), groupID: group.id)
            change(&rule)
            return rule
        }
        func with(_ rules: [Rule], _ change: (inout FilterConfiguration) -> Void = { _ in }) -> FilterConfiguration {
            var c = FilterConfiguration(rules: rules, groups: [group])
            change(&c)
            return c
        }
        func profile(_ mode: OperatingMode, _ groups: [UUID]) throws -> Profile {
            let ids = groups.map { "\"\($0)\"" }.joined(separator: ",")
            let text = #"{"id":"\#(id(4))","name":"P","symbolName":"s","mode":"\#(mode.rawValue)","incomingDefault":"deny","wifiNetworks":[],"activatesOnEthernet":false,"isFallback":false,"autoSwitch":true,"enabledGroupIDs":[\#(ids)],"enabledBlocklistIDs":[],"sortOrder":0}"#
            return try JSONDecoder().decode(Profile.self, from: Data(text.utf8))
        }
        let list = Blocklist(id: id(5), name: "L", source: .builtIn(version: 1), updatedAt: time(7))
        let entries = BlocklistEntries(["a.example", "*.b.example", "192.0.2.1", "198.51.100.0/24", "https://c.example/x"].compactMap(BlocklistEntry.init))
        let deny = ManagedSettings.ManagedRule(action: .deny, app: "/usr/bin/x", team: nil, server: .host("m.example"), port: .any, transport: .any, direction: .outgoing, name: nil)
        let paused = with([rule()]) { $0.pause = FilterPause(until: time(50), bootTime: time(100)); $0.monitorOnly = true }
        func now(_ change: (inout FilterForm.Now) -> Void) -> FilterForm.Now { var now = FilterForm.Now(); change(&now); return now }
        let (home, unknown, bare) = try (profile(.alert, [group.id]), profile(.silentDeny, []), profile(.silentAllow, [id(9)]))
        let signature = try #require(NetworkSignature(subnet: CIDR("192.0.2.0/24")!, gatewayMAC: "02:00:00:00:00:01"))
        let networks = with([rule()]) { $0.profile = home; $0.unknownNetworkProfile = unknown; $0.noVPNProfile = bare }
        return [
            Case(name: "known network", configuration: networks),
            Case(name: "unknown network", configuration: networks, now: now { $0.isUnknownNetwork = true }),
            Case(name: "without VPN", configuration: networks, now: now { $0.isUnknownNetwork = true; $0.isOutsideVPN = true }),
            Case(name: "announced count", configuration: with([]), contents: [.init(version: .init(id: id(5), updatedAt: time(7), count: 2), entries: BlocklistEntries(entries.prefix(1)))]),
            Case(name: "schedules of lists", configuration: with([]) { $0.blocklists = [list]; $0.schedules = [open, Schedule(id: id(6), name: "T")]; $0.listSchedules = [list.id: open.id]; $0.listGroupSchedules = [list.id: id(6)] },
                 contents: [.init(version: .init(id: list.id, updatedAt: list.updatedAt, count: entries.count), entries: entries)]),
            Case(name: "list schedule for nothing", configuration: with([]) { $0.schedules = [open]; $0.listSchedules = [id(5): open.id] }),
            Case(name: "list without its schedule", configuration: with([]) { $0.blocklists = [list]; $0.listGroupSchedules = [list.id: id(6)] }),
            Case(name: "missing schedule", configuration: with([rule { $0.scheduleID = id(6) }]) { $0.schedules = [open] }),
            Case(name: "missing schedule of a separator", configuration: with([rule { $0.sectionScheduleID = id(6); $0.scheduleID = open.id }]) { $0.schedules = [open] }),
            Case(name: "blocks unless allowed", configuration: with([rule(.ask) { $0.blocksUnlessAllowed = true }])),
            Case(name: "ports the wrong way round", configuration: with([rule { $0.condition.port = .range(90, 80) }])),
            Case(name: "local ranges", configuration: with([]) { $0.localRanges = ["10.0.0.0/8", "10.0.0.0/7", "fd00::/16", "fd00::/15"] }),
            Case(name: "times", configuration: with([rule { $0.createdAt = time(782_345_678.123_456_7); $0.lifetime = .until(time(1_000.000_000_1)) }]) { $0.dataLimitUntil = time(2_000.000_000_1) }),
            Case(name: "pause", configuration: paused),
            Case(name: "pause under managed settings", configuration: paused, now: now { $0.managed = ManagedSettings(mode: .silentDeny, rules: [deny]) }),
            Case(name: "route kill switch", configuration: with([rule(.allow) { $0.routeVia = .interface(name: "en0"); $0.routeIfUnavailable = .block }]) { $0.routingEnabled = true }),
            Case(name: "route that may fail", configuration: with([rule(.allow) { $0.routeVia = .vpn(serviceID: nil); $0.routeIfUnavailable = .direct }]) { $0.routingEnabled = true }),
            Case(name: "networks of a route", configuration: with([rule(.allow) { $0.routeVia = .profileNetwork(profileID: id(4)) }]) { $0.routingEnabled = true; $0.routeNetworks = [id(4): [signature]] }),
            Case(name: "second dot", configuration: with([]) { $0.hostGroups = [HostGroup(id: id(7), name: "H", entries: ["a.b..", "*.c.d..", "192.0.2.10-20"])] }),
            Case(name: "expression", configuration: with([rule { $0.condition.server = .regex("(") }])),
            Case(name: "limit of a local model", configuration: with([rule { $0.notes = LocalModelLimit.mark }])),
            Case(name: "rule until restart", configuration: with([rule { $0.lifetime = .untilRestart }]))
        ]
    }

    private static func hex(_ bytes: some Sequence<UInt8>) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    private static func line(_ one: Case) throws -> String {
        let update = ConfigurationUpdate(configuration: one.configuration, contents: one.contents)
        let data = Data(try #require(Tree(SavedForm.Dates.since2001.encoder.encode(update))).inOrder.text.utf8)
        var kinds: Set<UInt8> = []
        try FilterReadsTests.compare(update, one.name, &kinds)
        let problems = try FilterForm(data, isSaved: false).problems().map { "\($0.kind):\($0.holdsBack ? 1 : 0):\($0.place):\($0.numbers.0):\($0.numbers.1)" }
        let blocks = FilterForm.swiftBlocks(one.now.inForce(one.configuration), isStrict: false)
        let entries = one.contents.flatMap { $0.entries.map { "\($0.kind.code) \($0.value)" } }
        return [one.name, hex(one.now.bytes), String(decoding: data, as: UTF8.self), hex(blocks.rules), hex(blocks.routes), problems.joined(separator: ","), entries.joined(separator: ",")].joined(separator: "\t")
    }

    @Test func theRecordIsWhatSwiftDoes() throws {
        let lines = try Self.cases().map(Self.line)
        if ProcessInfo.processInfo.environment["ENGF_RECORD_FILTER"] != nil { try Data((lines.joined(separator: "\n") + "\n").utf8).write(to: Self.file) }
        let recorded = try String(contentsOf: Self.file, encoding: .utf8).split(separator: "\n").map(String.init)
        #expect(recorded.count == lines.count)
        for (recorded, line) in zip(recorded, lines) where recorded != line { Issue.record("recorded: \(recorded)\nnow: \(line)") }
    }
}
