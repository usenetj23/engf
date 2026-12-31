import Foundation
import Testing
@testable import ENGFCore

@Suite struct ModelFormatTests {
    static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    struct Sample: Sendable, CustomTestStringConvertible {
        let name: String
        let encode: @Sendable () throws -> String
        let roundTrips: @Sendable (Data) throws -> Bool
        var holdsSets = false
        var testDescription: String { name }

        init<T: Codable & Equatable & Sendable>(_ name: String, _ value: T, holdsSets: Bool = false) {
            self.name = name
            self.holdsSets = holdsSets
            encode = { String(decoding: try ModelFormatTests.encoder.encode(value), as: UTF8.self) }
            roundTrips = { try JSONDecoder().decode(T.self, from: $0) == value }
        }

        init<T: Codable & Sendable>(_ name: String, reencoded value: T) {
            self.name = name
            encode = { String(decoding: try ModelFormatTests.encoder.encode(value), as: UTF8.self) }
            roundTrips = { data in try ModelFormatTests.encoder.encode(JSONDecoder().decode(T.self, from: data)) == data }
        }
    }

    static let id1 = UUID(uuidString: "11111111-1111-4111-8111-111111111111")!
    static let id2 = UUID(uuidString: "22222222-2222-4222-8222-222222222222")!
    static let id3 = UUID(uuidString: "33333333-3333-4333-8333-333333333333")!
    static let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    static let t1 = Date(timeIntervalSince1970: 1_800_003_600.5)

    static let signed = CodeSigning(kind: .developerID, signerName: "Example Ltd", teamID: "ABCDE12345", cdhash: "00ff",
                                    identifier: "com.example.tool")
    static let app = AppIdentity(name: "Example", letter: "E", tileHex: "#112233", bundleID: "com.example.app",
                                 path: "/Applications/Example.app/Contents/MacOS/Example", helperName: "Helper",
                                 helperBundleID: "com.example.app.helper", signing: signed, groupNames: ["Work"],
                                 containerBundleID: "com.example.container")
    static let appRef = AppRef(name: "Example", letter: "E", tileHex: "#112233", bundleID: "com.example.app", teamID: "ABCDE12345",
                               path: "/usr/local/bin/example", identifyBy: .path, pinnedHash: "00ff", signingIdentifier: "com.example.tool")
    static let endpoint = Endpoint(host: "Api.Example.COM", ip: "203.0.113.7", port: 443, transport: .quic,
                                   geo: GeoLocation(city: "Zurich", country: "Switzerland", countryCode: "CH", latitude: 47.37,
                                                    longitude: 8.54, region: "Zurich"),
                                   onLocalSubnet: false, localPort: 51000, onLink: false, onBroadcast: false)

    static var fullRule: Rule {
        var condition = RuleCondition(app: .app(appRef), server: .domain("example.com"), port: .range(1000, 2000), transport: .udp,
                                      direction: .both, interface: .kind(.vpn), geo: .except(["CN", "RU"]), via: appRef)
        condition.owner = .user(501)
        condition.verifiedOnly = true
        condition.script = ScriptRef(path: "/tmp/a.py", sha256: "ab", stamp: "1-2-3")
        condition.whileInterface = .inactive(.vpn)
        var rule = Rule(id: id1, name: "Named", notes: "Notes", action: .allow, condition: condition, isEnabled: false, createdAt: t0,
                        modifiedAt: t1, lastMatchedAt: t1, matchCount: 42, lifetime: .until(t1), groupID: id2, sortOrder: 3,
                        exceptionForBlocklistID: id3, isPriority: true, isUnapproved: true,
                        extras: RuleExtras(hostGroupID: id3, appGroupID: id2, capture: true, alert: true, sound: "Ping"),
                        scheduleID: id3, sectionScheduleID: id2, scheduledAction: .deny, machineID: "mac-1")
        rule.blocksUnlessAllowed = true
        rule.coversHelpers = true
        rule.vpn = .required
        rule.exitCountry = ExitCountryRule(countries: ["CH"], whenUnknown: .allow)
        rule.routeVia = .interface(name: "en0")
        rule.routeIfUnavailable = .block
        rule.routeFallback = RouteFallback(interface: "en5")
        rule.serviceClass = .background
        return rule
    }

    static var minimalRule: Rule {
        Rule(id: id1, action: .deny, condition: RuleCondition(), createdAt: t0, groupID: id2)
    }

    static var fullBlocklist: Blocklist {
        var list = Blocklist(id: id1, name: "List", summary: "Summary", source: .remote(url: URL(string: "https://example.com/l.txt")!),
                             isEnabled: false, entries: ["ads.example", "*.track.example", "10.0.0.0/8", "192.0.2.1"].compactMap(BlocklistEntry.init),
                             blockedToday: 4, updatedAt: t0, sortOrder: 2)
        list.checkedAt = t1
        list.lastError = "Failed"
        list.skippedLines = 3
        list.subscriptionInterval = 3600
        list.chosenInterval = 7200
        list.scope = .browsersOnly
        list.feedCsvColumn = 2
        list.machineID = "mac-1"
        list.etag = "\"e\""
        list.lastModified = "Mon"
        list.reportsOnly = true
        return list
    }

    static var fullProfile: Profile {
        var profile = Profile(id: id1, name: "Home", symbolName: "house", mode: .silentDeny, incomingDefault: .deny,
                              wifiNetworks: ["Net"], activatesOnEthernet: true, isFallback: true, autoSwitch: false,
                              enabledGroupIDs: [id2], enabledBlocklistIDs: [id3], sortOrder: 5, machineID: "mac-1")
        profile.activatesOnHotspot = true
        profile.activatesWithoutVPN = false
        profile.activatesWithVPN = true
        profile.scheduleID = id2
        profile.isSchedulePaused = true
        profile.activatesAtDailyBytes = 5_000_000_000
        profile.trustsLocalNetwork = false
        profile.dnsDomainResolvers = ["corp 10.0.0.1"]
        return profile
    }

    static var fullConfiguration: RuleEngine.Configuration {
        var c = RuleEngine.Configuration(rules: [minimalRule], groups: [RuleGroup(id: id2, name: "Group", color: .coral, isEnabled: false,
                                                                                 sortOrder: 1, machineID: "mac-1")],
                                         blocklists: [], appGroups: [AppGroup(id: id3, name: "Apps", members: [appRef], category: "Dev", tags: ["Tag"])],
                                         profile: fullProfile, mode: .silentAllow, filterEnabled: false,
                                         allowIncomingFromLocalNetwork: false, pause: FilterPause(until: t1, bootTime: t0), lockdown: true,
                                         monitorOnly: true, order: [id1, id3], alertTimeout: 30, allowUnanswered: true, readServerNames: true)
        c.blocklistsFollowAliases = true
        c.deniesWithoutApp = true
        c.listSchedules = [id1: id2]
        c.helpersAnyProgram = true
        c.vpnKillSwitch = true
        c.noVPNProfile = Profile(id: id2, name: "No VPN")
        c.unknownNetworkProfile = Profile(id: id3, name: "Unknown")
        c.profileNetwork = "fingerprint"
        c.localRanges = ["100.64.0.0/10"]
        c.encryptsSavedCopy = false
        c.routingEnabled = true
        c.linkFallbacks = [id1]
        c.routeViaVPN = true
        c.callMode = true
        c.callModeApps = [appRef]
        c.dataLimited = [appRef]
        c.dataLimitUntil = t1
        c.exitCountries = ["en0": "CH"]
        c.exitReadAt = t0
        return c
    }

    static var alteredSettings: AppSettings {
        var s = AppSettings()
        s.showMenuBarIcon = false
        s.showDockIcon = true
        s.launchAtLogin = true
        s.showAlerts = false
        s.playAlertSound = true
        s.historyRetentionDays = 7
        s.switchProfilesAutomatically = false
        s.showLocations = false
        s.defaultAlertScope = .group(id1)
        s.defaultAlertRemember = .hours2
        s.resolveHostNames = true
        s.allowIncomingFromLocalNetwork = false
        s.updateCityDatabaseMonthly = true
        s.homeLocationSource = .pinned
        s.pinnedHomeLocation = GeoPoint(longitude: 8.5, latitude: 47.4)
        s.askBeforeQuitting = false
        return s
    }

    static let samples: [Sample] = {
        var list: [Sample] = []
        for action in RuleAction.allCases { list.append(Sample("RuleAction.\(action)", action)) }
        let apps: [AppMatcher] = [.any, .app(appRef), .group(id1), .tag("work"), .appleServices,
                                  .developer(DeveloperRef(teamID: "ABCDE12345", name: "Example"))]
        for (i, m) in apps.enumerated() { list.append(Sample("AppMatcher.\(i)", m)) }
        let servers: [ServerMatcher] = [.any, .host("a.example.com"), .domain("example.com"), .cidr(CIDR("10.0.0.0/8")!),
                                        .cidr(CIDR("2001:db8::1")!), .group(id1), .network(.onLink), .network(.bonjour),
                                        .regex("^a.*$"), .unsupported(kind: "future", value: "x"), .unsupported(kind: "bare", value: nil)]
        for (i, m) in servers.enumerated() { list.append(Sample("ServerMatcher.\(i)", m)) }
        let ports: [PortMatcher] = [.any, .single(443), .range(10, 20), .group(id1)]
        for (i, m) in ports.enumerated() { list.append(Sample("PortMatcher.\(i)", m)) }
        let interfaces: [InterfaceMatcher] = [.any, .kind(.ethernet), .named("utun3")]
        for (i, m) in interfaces.enumerated() { list.append(Sample("InterfaceMatcher.\(i)", m)) }
        let geos: [GeoMatcher] = [.any, .countries(["PL", "DE"]), .except(["CN"])]
        for (i, m) in geos.enumerated() { list.append(Sample("GeoMatcher.\(i)", m)) }
        list.append(Sample("ProcessOwner.system", ProcessOwner.system))
        list.append(Sample("ProcessOwner.user", ProcessOwner.user(501)))
        let lifetimes: [RuleLifetime] = [.forever, .untilQuit, .untilRestart, .untilLogout, .until(t1)]
        for (i, l) in lifetimes.enumerated() { list.append(Sample("RuleLifetime.\(i)", l)) }
        for t in TransportMatcher.allCases { list.append(Sample("TransportMatcher.\(t)", t)) }
        for d in DirectionMatcher.allCases { list.append(Sample("DirectionMatcher.\(d)", d)) }
        for c in GroupColor.allCases { list.append(Sample("GroupColor.\(c)", c)) }
        list.append(Sample("RuleExtras.empty", RuleExtras()))
        list.append(Sample("RuleGroup.minimal", RuleGroup(id: id1, name: "G")))
        var group = RuleGroup(id: id1, name: "G", color: .navy, isEnabled: false, sortOrder: 9, machineID: "m")
        group.keepsAtBottom = true
        list.append(Sample("RuleGroup.full", group))
        list.append(Sample("RuleCondition.default", RuleCondition()))
        list.append(Sample("Rule.minimal", minimalRule))
        list.append(Sample("Rule.full", fullRule))
        list.append(Sample("Configuration.minimal", reencoded: RuleEngine.Configuration()))
        list.append(Sample("Configuration.full", reencoded: fullConfiguration))
        list.append(Sample("CodeSigning.full", signed))
        list.append(Sample("CodeSigning.apple", CodeSigning.apple))
        list.append(Sample("AppIdentity.full", app))
        list.append(Sample("AppIdentity.kernel", AppIdentity.kernel))
        list.append(Sample("AppRef.full", appRef))
        list.append(Sample("AppRef.minimal", AppRef(name: "x")))
        list.append(Sample("AppGroup.minimal", AppGroup(id: id1, name: "G")))
        list.append(Sample("AppGroup.full", AppGroup(id: id1, name: "G", members: [appRef], scheduleID: id2, machineID: "m",
                                                     category: " Dev ", tags: ["B", "a", "b"])))
        list.append(Sample("ResponsibleApp", ResponsibleApp(name: "Term", bundleID: "com.apple.Terminal", path: "/T", signing: .apple)))
        list.append(Sample("Blocklist.minimal", Blocklist(id: id1, name: "L", source: .imported(path: "/tmp/l"), updatedAt: t0)))
        list.append(Sample("Blocklist.builtIn", Blocklist(id: id1, name: "L", source: .builtIn(version: 3), updatedAt: t0)))
        list.append(Sample("Blocklist.full", fullBlocklist))
        list.append(Sample("Profile.minimal", Profile(id: id1, name: "P")))
        list.append(Sample("Profile.full", fullProfile))
        for m in OperatingMode.allCases { list.append(Sample("OperatingMode.\(m)", m)) }
        list.append(Sample("NetworkContext", NetworkContext(ssid: "Net", isEthernet: true)))
        list.append(Sample("Endpoint.full", endpoint))
        list.append(Sample("Endpoint.minimal", Endpoint(host: nil, ip: "::", port: 0, transport: .icmp)))
        list.append(Sample("GeoLocation.local", GeoLocation.local))
        list.append(Sample("NetworkInterface", NetworkInterface(name: "en7", kind: .other)))
        let sources: [Verdict.Source] = [.rule(id1), .blocklist(id: id1, entry: "*.x.com"), .modeDefault(.silentDeny), .incomingDefault,
                                         .oneTimeDecision, .filterDisabled, .systemEssential, .localNetworkIncoming, .paused, .lockdown,
                                         .vpnKillSwitch, .callMode, .dataLimit, .intrusionPrevention(sid: 7), .protocolMismatch,
                                         .bytePattern, .weakTls]
        for (i, s) in sources.enumerated() {
            list.append(Sample("Verdict.\(i)", Verdict(action: .deny, source: s, reason: "Why", wouldHave: i == 0 ? .ask : nil)))
        }
        var connection = Connection(id: "cid", app: app, endpoint: endpoint, direction: .incoming, interface: .ethernet, state: .datagram,
                                    bytesSent: 10, bytesReceived: 20, connectionCount: 3, firstSeen: t0, lastSeen: t1, establishedAt: t0,
                                    isLive: true, pid: 77, verdict: Verdict(action: .allow, source: .rule(id1), reason: "R"))
        list.append(Sample("Connection.plain", connection))
        connection.identifiedProtocol = nil
        list.append(Sample("Connection.computedID", Connection(app: app, endpoint: endpoint, firstSeen: t0,
                                                               verdict: Verdict(action: .deny, source: .lockdown, reason: "L"))))
        list.append(Sample("PendingAlert", PendingAlert(id: id1, createdAt: t0, app: app, endpoint: endpoint, direction: .incoming,
                                                        interface: .loopback, pid: 5, attemptCount: 2)))
        var decision = AlertDecision(action: .allow, serverScope: .group(id1), portScope: .any, remember: .minutes5, origin: .queueFull,
                                     notes: "N")
        decision.starter = appRef
        decision.onlyThisProfile = true
        list.append(Sample("AlertDecision.full", decision))
        list.append(Sample("AlertDecision.quick", AlertDecision.quick(.deny)))
        list.append(Sample("AppSettings.default", AppSettings(), holdsSets: true))
        list.append(Sample("AppSettings.altered", alteredSettings, holdsSets: true))
        list.append(Sample("FilterPause.until", FilterPause(until: t1, bootTime: t0)))
        list.append(Sample("FilterPause.restart", FilterPause(until: nil, bootTime: t0)))
        let statuses: [FilterStatus] = [.active, .off, .monitoringOnly, .unavailable(reason: "No")]
        for (i, s) in statuses.enumerated() { list.append(Sample("FilterStatus.\(i)", s)) }
        list.append(Sample("TrafficSample", TrafficSample(bucketStart: t0, bytesIn: 1, bytesOut: 2, connections: 3, denied: 4)))
        list.append(Sample("TrafficTotals", TrafficTotals(bytesIn: 5, bytesOut: 6, connections: 7, denied: 8)))
        for r in TrafficRange.allCases { list.append(Sample("TrafficRange.\(r)", r)) }
        for r in TrafficResolution.allCases { list.append(Sample("TrafficResolution.\(r)", r)) }
        for s in HomeLocationSource.allCases { list.append(Sample("HomeLocationSource.\(s)", s)) }
        return list
    }()

    @Test func recordWhenAsked() throws {
        guard let path = ProcessInfo.processInfo.environment["ENGF_RECORD_FORMATS"] else { return }
        var out = "// Generated by ModelFormatTests with ENGF_RECORD_FORMATS.\n"
        out += "enum ModelFormatFixtures {\n    static let json: [String: String] = [\n"
        for sample in Self.samples { out += "        \(String(reflecting: sample.name)): ##\"\(try sample.encode())\"##,\n" }
        out += "    ]\n}\n"
        try out.write(toFile: path, atomically: true, encoding: .utf8)
    }

    @Test(arguments: samples) func encodesAsBefore(_ sample: Sample) throws {
        guard ProcessInfo.processInfo.environment["ENGF_RECORD_FORMATS"] == nil else { return }
        let fixture = try #require(ModelFormatFixtures.json[sample.name], "no fixture for \(sample.name)")
        if sample.holdsSets {
            #expect(try Self.canonical(sample.encode()) == Self.canonical(fixture))
        } else {
            #expect(try sample.encode() == fixture)
        }
        #expect(try sample.roundTrips(Data(fixture.utf8)))
    }

    static func canonical(_ json: String) throws -> String {
        func sorted(_ value: Any) -> Any {
            if let numbers = value as? [NSNumber], !numbers.isEmpty { return numbers.sorted { $0.doubleValue < $1.doubleValue } }
            if let array = value as? [Any] { return array.map(sorted) }
            if let object = value as? [String: Any] { return object.mapValues(sorted) }
            return value
        }
        let object = sorted(try JSONSerialization.jsonObject(with: Data(json.utf8)))
        return String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
    }

    @Test func everyFixtureHasASample() {
        #expect(Set(ModelFormatFixtures.json.keys) == Set(Self.samples.map(\.name)))
    }


    private func decode<T: Decodable>(_ type: T.Type, _ json: String) throws -> T {
        try JSONDecoder().decode(type, from: Data(json.utf8))
    }

    @Test func olderRuleDecodesWithDefaults() throws {
        let json = #"{"id":"\#(Self.id1)","name":"","notes":"","action":"ask","isEnabled":true,"createdAt":0,"matchCount":0,"#
            + #""lifetime":{"kind":"forever"},"groupID":"\#(Self.id2)","sortOrder":0,"#
            + #""condition":{"app":{"kind":"any"},"server":{"kind":"any"},"port":{"any":{}},"transport":"any"}}"#
        let rule = try decode(Rule.self, json)
        #expect(!rule.isPriority && !rule.isUnapproved && rule.extras == nil && rule.vpn == nil)
        #expect(rule.condition.direction == .outgoing && rule.condition.interface == .any && rule.condition.geo == .any)
        #expect(!rule.condition.verifiedOnly && rule.condition.owner == nil)
    }

    @Test func ruleFieldsOfALaterVersionReadAsUnset() throws {
        var object = try #require(try JSONSerialization.jsonObject(with: Self.encoder.encode(Self.fullRule)) as? [String: Any])
        object["exitCountry"] = ["future": true]
        object["routeIfUnavailable"] = "teleport"
        object["serviceClass"] = "warp"
        object["routeFallback"] = 7
        let rule = try JSONDecoder().decode(Rule.self, from: JSONSerialization.data(withJSONObject: object))
        #expect(rule.exitCountry == nil && rule.routeIfUnavailable == nil && rule.serviceClass == nil && rule.routeFallback == nil)
        #expect(rule.routeVia == .interface(name: "en0"))
    }

    @Test func unknownKindsAreRefusedOrKept() throws {
        #expect(throws: DecodingError.self) { try decode(AppMatcher.self, #"{"kind":"robot"}"#) }
        #expect(throws: DecodingError.self) { try decode(InterfaceMatcher.self, #"{"kind":"kind","value":"radio"}"#) }
        #expect(throws: DecodingError.self) { try decode(RuleLifetime.self, #"{"kind":"someday"}"#) }
        #expect(throws: DecodingError.self) { try decode(ServerMatcher.self, #"{"kind":"cidr","value":"nope"}"#) }
        #expect(try decode(ServerMatcher.self, #"{"kind":"network","value":"mars"}"#) == .unsupported(kind: "network", value: "mars"))
        #expect(try decode(ServerMatcher.self, #"{"kind":"host","value":"A.Example.COM."}"#) == .host("a.example.com"))
        #expect(try decode(AppMatcher.self, #"{"kind":"tag","tag":"  Work  Stuff "}"#) == .tag("work stuff"))
        #expect(try decode(GroupColor.self, #""ultraviolet""#) == .gray)
    }

    @Test func olderConfigurationDecodesWithDefaults() throws {
        let json = #"{"rules":[],"groups":[],"blocklists":[],"appGroups":[],"mode":"alert","filterEnabled":true}"#
        let c = try decode(RuleEngine.Configuration.self, json)
        #expect(c.allowIncomingFromLocalNetwork && !c.lockdown && c.alertTimeout == 120 && c.encryptsSavedCopy)
        #expect(c.order == nil && c.hostGroups.isEmpty && c.routeNetworks.isEmpty && !c.routeViaVPN)
        #expect(throws: DecodingError.self) { try decode(RuleEngine.Configuration.self, #"{"rules":[]}"#) }
        let later = #"{"rules":[],"groups":[],"blocklists":[],"appGroups":[],"mode":"alert","filterEnabled":true,"routeViaVPN":"yes","routeNetworks":5}"#
        let tolerant = try decode(RuleEngine.Configuration.self, later)
        #expect(!tolerant.routeViaVPN && tolerant.routeNetworks.isEmpty)
    }

    @Test func emptySettingsAreTheDefaults() throws {
        #expect(try decode(AppSettings.self, "{}") == AppSettings())
        let s = try decode(AppSettings.self, #"{"homeLocationSource":"satellite","historyRetentionDays":3}"#)
        #expect(s.homeLocationSource == .region && s.historyRetentionDays == 3)
    }

    @Test func olderGroupsAndListsDecode() throws {
        let group = try decode(AppGroup.self, #"{"id":"\#(Self.id1)","name":"G","members":[]}"#)
        #expect(group.category.isEmpty && group.tags.isEmpty)
        let ruleGroup = try decode(RuleGroup.self, #"{"id":"\#(Self.id1)","name":"G","color":"red","isEnabled":true,"sortOrder":0}"#)
        #expect(ruleGroup.machineID == nil && ruleGroup.keepsAtBottom == nil)
    }
}

@Suite struct ModelWordingTests {
    @Test func profileSubtitles() {
        #expect(Profile(name: "P").subtitle() == "Manual only")
        #expect(Profile(name: "P", mode: .silentDeny, wifiNetworks: ["Home"], activatesOnEthernet: true).subtitle()
            == "Wi-Fi “Home”, Ethernet, Silent Deny")
        var fallback = Profile(name: "P", mode: .silentAllow, isFallback: true)
        fallback.activatesOnHotspot = true
        #expect(fallback.subtitle() == "Fallback for unknown networks, Hotspot")
        #expect(Profile(name: "P", wifiNetworks: ["Home"]).subtitle(boundNetworks: 2) == "2 known networks")
        #expect(Profile(name: "P", activatesOnEthernet: true).subtitle(boundNetworks: 1) == "1 known network")
        #expect(Profile(name: "P", mode: .silentAllow, wifiNetworks: ["Home"], autoSwitch: false).subtitle() == "Manual only, Silent Allow")
    }

    @Test func modeAndStatusWords() {
        #expect(OperatingMode.allCases.map(\.longTitle) == ["Alert Mode", "Silent Allow", "Silent Deny"])
        #expect(OperatingMode.allCases.map(\.defaultAction) == [.ask, .allow, .deny])
        #expect(IncomingDefault.allCases.map(\.title) == ["Allow", "Deny"])
        #expect(FilterStatus.unavailable(reason: "x").text == "Filter unavailable: x")
        #expect([FilterStatus.active, .off, .monitoringOnly].map(\.shortText) == ["Active", "Off", "Monitoring"])
        #expect(RuleAction.allCases.map(\.strictness) == [0, 2, 1, -1])
        #expect(TrafficRange.allCases.map(\.resolution) == [.tenSeconds, .minute, .minute, .hour, .day, .day, .day])
        #expect(TrafficRange.m12.label == "1y" && TrafficRange.h1.title == "Last hour")
        #expect(NetworkInterface(name: "", kind: .other).displayName == "Unknown")
        #expect(NetworkInterface.wifi.displayName == "Wi-Fi (en0)")
    }
}
