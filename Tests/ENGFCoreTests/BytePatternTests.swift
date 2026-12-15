import Foundation
import Testing
@testable import ENGFCore

@Suite("Byte patterns of own applications") struct BytePatternTests {
    typealias F = Fx

    private func pattern(_ hex: String, offset: Int = 0, end: Int? = nil, _ direction: BytePattern.Direction = .outbound) throws -> BytePattern {
        try BytePattern.parse(hex: hex, offset: offset, offsetEnd: end, direction: direction)
    }

    private func object(_ patterns: [BytePattern], name: String = "Voice") -> BytePatternObject {
        BytePatternObject(name: name, patterns: patterns.compactMap(\.compiled))
    }

    private func outgoing() -> FlowInspection.Endpoints {
        FlowInspection.Endpoints(localIP: "192.168.1.20", localPort: 50_000, remoteIP: "93.184.215.14", remotePort: 5_060,
                                 datagram: false, servicePort: 5_060)
    }

    private let on = InspectionEngine(InspectionSettings(identifies: true))
    private let sip = Array("INVITE sip:bob@example.org SIP/2.0\r\n".utf8)


    @Test func parsesHexAndWildcardsIntoOneCanonicalForm() throws {
        #expect(try pattern("16 03 ?? 01").hex == "16 03 ?? 01")
        #expect(try pattern("1603??01").hex == "16 03 ?? 01")
        #expect(try pattern(" 0a  Ff ").hex == "0A FF")
        #expect(try pattern("41", offset: 5, end: 5).offsetEnd == nil)
        #expect(try pattern("41", offset: 5, end: 9).offsetEnd == 9)
    }

    @Test(arguments: ["", "   ", "4", "414", "GG", "0x41", "41-42", "4?", "?4", "??", "?? ?? ??", "41,42", "４１", "41\n42x"])
    func refusesWhatIsNotExactlyTheForm(text: String) {
        #expect(throws: BytePattern.Failure.self) { try pattern(text) }
    }

    @Test func refusesLengthAndOffsetOutsideTheBounds() throws {
        let sixtyFour = Array(repeating: "41", count: 64).joined()
        #expect(try pattern(sixtyFour).hex.split(separator: " ").count == 64)
        #expect(throws: BytePattern.Failure.self) { try pattern(sixtyFour + "41") }
        #expect(throws: BytePattern.Failure.self) { try pattern(String(repeating: "41", count: 100_000)) }
        #expect(throws: BytePattern.Failure.self) { try pattern("41", offset: -1) }
        #expect(throws: BytePattern.Failure.self) { try pattern("41", offset: 2_048) }
        #expect(try pattern("41", offset: 2_047).offset == 2_047)
        #expect(throws: BytePattern.Failure.self) { try pattern("41 42", offset: 2_047) }
        #expect(throws: BytePattern.Failure.self) { try pattern("41", offset: 10, end: 9) }
        #expect(throws: BytePattern.Failure.self) { try pattern("41", offset: 0, end: 2_048) }
    }

    @Test func aPatternRoundTripsAndOnesThatDoNotReadAreFlagged() throws {
        let original = try pattern("16 03 ?? 01", offset: 2, end: 8, .inbound)
        let back = try JSONDecoder().decode(BytePattern.self, from: JSONEncoder().encode(original))
        #expect(back == original && back.problem == nil)
        let bad = try JSONDecoder().decode(BytePattern.self, from: Data(#"{"hex":"zz","direction":"outbound"}"#.utf8))
        #expect(bad.problem != nil && bad.compiled == nil)
        let lowercase = try JSONDecoder().decode(BytePattern.self, from: Data(#"{"hex":"ab","direction":"inbound"}"#.utf8))
        #expect(lowercase.problem != nil)
    }


    @Test func wildcardsMatchAnyByteAndOffsetsPinThePosition() throws {
        let data: [UInt8] = [0x00, 0x16, 0x03, 0x99, 0x01, 0x07]
        #expect(try pattern("16 03 ?? 01", offset: 1).compiled?.matches(data) == true)
        #expect(try pattern("16 03 ?? 01", offset: 0).compiled?.matches(data) == false)
        #expect(try pattern("16 03 ?? 01", offset: 0, end: 3).compiled?.matches(data) == true)
        #expect(try pattern("16 03 ?? 02", offset: 0, end: 3).compiled?.matches(data) == false)
        #expect(try pattern("?? 16").compiled?.matches(data) == true)
        #expect(try pattern("07", offset: 5).compiled?.matches(data) == true)
        #expect(try pattern("07 08", offset: 5).compiled?.matches(data) == false)
    }

    @Test func theScanStaysInsideTheFirst2048BytesAndTheData() throws {
        var data = [UInt8](repeating: 0, count: 4_096)
        data[2_040] = 0xAB; data[2_050] = 0xAB
        #expect(try pattern("AB", offset: 2_040, end: 2_047).compiled?.matches(data) == true)
        #expect(try pattern("AB", offset: 2_041, end: 2_047).compiled?.matches(data) == false)
        #expect(try pattern("AB", offset: 2_047).compiled?.matches(data) == false)
        #expect(try pattern("00 00", offset: 0, end: 2_046).compiled?.matches(Array(data.prefix(1))) == false)
        #expect(try pattern("00").compiled?.matches([]) == false)
    }

    @Test func theLongestPatternOverTheWholeWindowIsBounded() throws {
        let hex = Array(repeating: "41", count: 63).joined() + "42"
        let long = try pattern(hex, offset: 0, end: 2_048 - 64)
        let data = [UInt8](repeating: 0x41, count: 4_096)
        let started = Date()
        for _ in 0..<20 { #expect(long.compiled?.matches(data) == false) }
        #expect(Date().timeIntervalSince(started) < 10)
    }


    @Test func aHitEndsTheFlowAndAMissChangesNothing() throws {
        let invite = object([try pattern("49 4E 56 49 54 45")])
        var hit = FlowInspection(outgoing(), bytePatterns: [invite])
        #expect(hit.consume(sip, at: 0, outbound: true, engine: on) == .dropPattern("Voice"))
        #expect(hit.droppedByPattern == "Voice")
        let report = hit.report(connectionID: "id", host: "sip.example.org")
        #expect(report.droppedByPattern == "Voice" && InspectionReport.patternDropReason("Voice") == "Byte pattern of Voice")

        var miss = FlowInspection(outgoing(), bytePatterns: [invite])
        let before = miss.consume(Array("REGISTER sip:x SIP/2.0\r\n".utf8), at: 0, outbound: true, engine: on)
        var none = FlowInspection(outgoing())
        #expect(before == none.consume(Array("REGISTER sip:x SIP/2.0\r\n".utf8), at: 0, outbound: true, engine: on))
        #expect(before == .pass && miss.droppedByPattern == nil)
    }

    @Test func theDirectionOfThePatternIsHonoured() throws {
        let received = object([try pattern("49 4E 56", .inbound)])
        var sent = FlowInspection(outgoing(), bytePatterns: [received])
        #expect(sent.consume(sip, at: 0, outbound: true, engine: on) == .pass)
        var back = FlowInspection(outgoing(), bytePatterns: [received])
        #expect(back.consume(sip, at: 0, outbound: false, engine: on) == .dropPattern("Voice"))
    }

    @Test func nothingEndsWithoutInspectionOrWhileMonitoringOrPaused() throws {
        let invite = object([try pattern("49 4E 56")])
        var off = FlowInspection(outgoing(), bytePatterns: [invite])
        #expect(off.consume(sip, at: 0, outbound: true, engine: InspectionEngine(InspectionSettings(identifies: false))) == .pass)
        var monitoring = FlowInspection(outgoing(), bytePatterns: [invite])
        #expect(monitoring.consume(sip, at: 0, outbound: true, engine: on, mayDrop: false) == .pass)
        #expect(monitoring.droppedByPattern == nil)
    }

    @Test func aPatternOnlyTightensItNeverChangesWhatAnIdentifiedFlowDoes() throws {
        let blocking = InspectionEngine(InspectionSettings(identifies: true, blocksMismatch: true))
        let request = Array("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        let ep = FlowInspection.Endpoints(localIP: "1.1.1.1", localPort: 1, remoteIP: "2.2.2.2", remotePort: 443, datagram: false, servicePort: 443)
        var plain = FlowInspection(ep)
        var patterned = FlowInspection(ep, bytePatterns: [object([try pattern("00 00 00 00")])])
        #expect(plain.consume(request, at: 0, outbound: true, engine: blocking) == patterned.consume(request, at: 0, outbound: true, engine: blocking))
    }


    private func engine(_ rules: [Rule], _ group: HostGroup, filterOn: Bool = true) -> RuleEngine {
        RuleEngine(RuleEngine.Configuration(rules: rules, groups: [F.group], mode: .silentAllow, hostGroups: [group]))
    }

    private func voice(_ patterns: [BytePattern]) -> HostGroup {
        HostGroup(name: "Voice", entries: ["*.voice.example"], kind: .application, ports: ["5060"], patterns: patterns)
    }

    @Test func onlyADenyRuleNamingTheObjectBringsItsPatternsAndTheServerIsNotNeeded() throws {
        let group = voice([try pattern("49 4E 56")])
        let deny = F.rule(.deny, server: .group(group.id))
        let elsewhere = F.req(host: "other.example", port: 9_999)
        #expect(engine([deny], group).bytePatterns(for: elsewhere, now: F.t0).map(\.name) == ["Voice"])
        #expect(engine([F.rule(.allow, server: .group(group.id))], group).bytePatterns(for: elsewhere, now: F.t0).isEmpty)
        #expect(engine([F.rule(.ask, server: .group(group.id))], group).bytePatterns(for: elsewhere, now: F.t0).isEmpty)
        #expect(engine([F.rule(.deny, server: .group(group.id), enabled: false)], group).bytePatterns(for: elsewhere, now: F.t0).isEmpty)
        #expect(engine([F.rule(.deny, server: .domain("voice.example"))], group).bytePatterns(for: elsewhere, now: F.t0).isEmpty)
    }

    @Test func theRulesOtherConditionsStillDecideWhetherThePatternsApply() throws {
        let group = voice([try pattern("49 4E 56")])
        let byApp = F.rule(.deny, app: .app(F.safari.ref()), server: .group(group.id))
        let e = engine([byApp], group)
        #expect(e.bytePatterns(for: F.req(F.safari), now: F.t0).count == 1)
        #expect(e.bytePatterns(for: F.req(F.slack), now: F.t0).isEmpty)
        let incomingOnly = F.rule(.deny, server: .group(group.id), direction: .incoming)
        #expect(engine([incomingOnly], group).bytePatterns(for: F.req(), now: F.t0).isEmpty)
    }

    @Test func anObjectWithoutPatternsOrWithOneThatDoesNotReadBringsNothing() throws {
        let plain = voice([])
        #expect(engine([F.rule(.deny, server: .group(plain.id))], plain).bytePatterns(for: F.req(), now: F.t0).isEmpty)
        let broken = voice([try JSONDecoder().decode(BytePattern.self, from: Data(#"{"hex":"zz","direction":"outbound"}"#.utf8))])
        #expect(engine([F.rule(.deny, server: .group(broken.id))], broken).bytePatterns(for: F.req(), now: F.t0).isEmpty)
    }

    @Test func theDecisionTimeVerdictOfTheObjectIsUnchanged() throws {
        let group = voice([try pattern("49 4E 56")])
        let e = engine([F.rule(.deny, server: .group(group.id))], group)
        #expect(e.evaluate(F.req(host: "eu.voice.example", port: 5_060), now: F.t0).action == .deny)
        #expect(e.evaluate(F.req(host: "other.example", port: 5_060), now: F.t0).action == .allow)
    }


    private func configuration(_ groups: [HostGroup]) -> FilterConfiguration {
        FilterConfiguration(rules: [], groups: [F.group], profile: F.profileAll, mode: .silentAllow, hostGroups: groups)
    }

    @Test func theValidatorRefusesTooManyOrUnreadablePatterns() throws {
        let one = try pattern("41")
        #expect(ConfigurationValidator.problems(in: configuration([voice([one])])).isEmpty)
        let nine = voice(Array(repeating: one, count: BytePattern.maximumPerObject + 1))
        #expect(!ConfigurationValidator.problems(in: configuration([nine])).isEmpty)
        let groups = (0..<9).map { _ in voice(Array(repeating: one, count: 8)) }
        #expect(!ConfigurationValidator.problems(in: configuration(groups)).isEmpty)
        let bad = try JSONDecoder().decode(BytePattern.self, from: Data(#"{"hex":"41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41 41","direction":"outbound"}"#.utf8))
        #expect(!ConfigurationValidator.problems(in: configuration([voice([bad])])).isEmpty)
        let wild = try JSONDecoder().decode(BytePattern.self, from: Data(#"{"hex":"?? ??","direction":"outbound"}"#.utf8))
        #expect(!ConfigurationValidator.problems(in: configuration([voice([wild])])).isEmpty)
        let hostile = try JSONDecoder().decode(BytePattern.self, from: Data(("{\"hex\":\"" + String(repeating: "41", count: 1_000_000) + "\",\"direction\":\"outbound\"}").utf8))
        #expect(hostile.hex.utf8.count <= BytePattern.maximumText + 1 && !ConfigurationValidator.problems(in: configuration([voice([hostile])])).isEmpty)
    }

    @Test func onlyAnOwnApplicationMayCarryPatternsAndTheyRoundTrip() throws {
        let host = HostGroup(name: "Plain", entries: ["a.example"], kind: .group, patterns: [try pattern("41")])
        #expect(!host.isWellFormed)
        #expect(!ConfigurationValidator.problems(in: configuration([host])).isEmpty)
        let group = voice([try pattern("16 03 ?? 01", offset: 0, end: 4, .inbound)])
        let back = try JSONDecoder().decode(HostGroup.self, from: JSONEncoder().encode(group))
        #expect(back == group && back.isWellFormed)
        let old = Data(#"{"id":"\#(UUID().uuidString)","name":"Old","entries":["a.example"],"kind":"application"}"#.utf8)
        #expect(try JSONDecoder().decode(HostGroup.self, from: old).patterns.isEmpty)
    }
}
