import Foundation
import Testing
@testable import ENGFCore



private func wireName(_ name: String) -> [UInt8] {
    var out: [UInt8] = []
    for label in name.split(separator: ".", omittingEmptySubsequences: false) {
        let raw = [UInt8](label.utf8)
        out.append(UInt8(raw.count)); out.append(contentsOf: raw)
    }
    out.append(0)
    return out
}

private func be16(_ value: Int) -> [UInt8] { [UInt8((value >> 8) & 0xff), UInt8(value & 0xff)] }

private func queryBytes(name: String, id: UInt16 = 0x4a3f, qtype: Int = 1, qclass: Int = 1) -> [UInt8] {
    var out: [UInt8] = [UInt8(id >> 8), UInt8(id & 0xff), 0x01, 0x00] + be16(1) + be16(0) + be16(0) + be16(0)
    out.append(contentsOf: wireName(name))
    out += be16(qtype) + be16(qclass)
    return out
}

private func twoQuestionPacket(pointingTo target: Int) -> [UInt8] {
    var out: [UInt8] = [0x12, 0x34, 0x01, 0x00] + be16(2) + be16(0) + be16(0) + be16(0)
    out.append(contentsOf: wireName("www.example.com"))
    out += be16(1) + be16(1)
    out += [0xc0, UInt8(target & 0xff)] + be16(28) + be16(1)
    return out
}

private func responseWithPointerAnswer(address: [UInt8], qtype: Int) -> [UInt8] {
    var out: [UInt8] = [0x4a, 0x3f, 0x81, 0x80] + be16(1) + be16(1) + be16(0) + be16(0)
    out.append(contentsOf: wireName("ads.example.com"))
    out += be16(qtype) + be16(1)
    out += [0xc0, 0x0c]
    out += be16(qtype) + be16(1) + [0x00, 0x00, 0x00, 0x3c] + be16(address.count) + address
    return out
}

@Suite("DNS firewall core") struct DNSFirewallTests {
    private static func ip(_ text: String) -> IPAddress {
        guard let value = IPAddress(text) else { Issue.record("test wanted a valid address: \(text)"); fatalError("unreachable") }
        return value
    }


    @Test func parsesAHandBuiltQuery() throws {
        let packet = try DNSPacket.parse(queryBytes(name: "Ads.Example.com"))
        #expect(packet.id == 0x4a3f)
        #expect(packet.isQuery && packet.opcode == 0 && packet.recursionDesired && !packet.isTruncated)
        #expect(packet.questions.count == 1)
        #expect(packet.question?.name == "ads.example.com")
        #expect(packet.question?.type == .a && packet.question?.classCode == .internet)
        #expect(packet.records.isEmpty)
    }

    @Test func keepsOtherQuestionTypesAndClassesOpaque() throws {
        let packet = try DNSPacket.parse(queryBytes(name: "svc.example", qtype: 65, qclass: 3))
        #expect(packet.question?.type == .other(65) && packet.question?.type.rawValue == 65)
        #expect(packet.question?.classCode == .other(3) && packet.question?.classCode.rawValue == 3)
        let aaaa = try DNSPacket.parse(queryBytes(name: "svc.example", qtype: 28))
        #expect(aaaa.question?.type == .aaaa)
    }

    @Test func parsesANameWrittenWithACompressionPointer() throws {
        let packet = try DNSPacket.parse(twoQuestionPacket(pointingTo: 16))
        #expect(packet.questions.count == 2)
        #expect(packet.questions[0].name == "www.example.com")
        #expect(packet.questions[1].name == "example.com")
        #expect(packet.questions[1].type == .aaaa)
    }

    @Test func parsesAnAnswerRecordWhoseNameIsAPointer() throws {
        let packet = try DNSPacket.parse(responseWithPointerAnswer(address: [203, 0, 113, 7], qtype: 1))
        #expect(packet.isResponse && packet.responseCode == .noError)
        #expect(packet.records.count == 1)
        #expect(packet.records[0].name == "ads.example.com")
        #expect(packet.records[0].ttl == 60)
        #expect(packet.records[0].address?.description == "203.0.113.7")
    }

    @Test func readsAAAARecordsFromTheWire() throws {
        let bytes = responseWithPointerAnswer(address: [0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [0x01], qtype: 28)
        let packet = try DNSPacket.parse(bytes)
        #expect(packet.records.first?.type == .aaaa)
        #expect(packet.records.first?.address?.description == "2001:db8::1")
        #expect(packet.records.first?.address?.isIPv6 == true)
    }

    @Test func nonAddressRecordsStayOpaqueAndGiveNoAddress() throws {
        var bytes = [UInt8]([0x4a, 0x3f, 0x81, 0x80]) + be16(1) + be16(1) + be16(0) + be16(0)
        bytes.append(contentsOf: wireName("alias.example.com"))
        bytes += be16(5) + be16(1)
        bytes += [0xc0, 0x0c] + be16(5) + be16(1) + [0x00, 0x00, 0x00, 0x3c] + be16(2) + [0xc0, 0x12]
        let packet = try DNSPacket.parse(bytes)
        #expect(packet.records.first?.type == .other(5))
        #expect(packet.records.first?.address == nil)
        #expect(packet.records.first?.data == [0xc0, 0x12])
    }

    @Test func acceptsBytesAfterTheAnswerSectionOnlyWhenTheHeaderAccountedForThem() throws {
        var bytes = queryBytes(name: "a.test") + [0x01, 0x02, 0x03]
        #expect(throws: DNSPacketError.trailingBytes(seen: 3)) { try DNSPacket.parse(bytes) }
        bytes[11] = 0x01
        let packet = try DNSPacket.parse(bytes)
        #expect(packet.question?.name == "a.test" && packet.records.isEmpty)
    }

    @Test func keepsUTF8LabelsAndNamesBadlyEncodedOnes() throws {
        let utf8 = try DNSPacket.parse(queryBytes(name: "café.local"))
        #expect(utf8.question?.name == "café.local")
        var badByte = [UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(1) + be16(0) + be16(0) + be16(0)
        badByte += [1, 0x80] + wireName("local") + be16(1) + be16(1)
        let broken = try DNSPacket.parse(badByte)
        #expect(broken.question?.name == "\u{FFFD}.local")
    }


    @Test func refusesPointerLoops() throws {
        #expect(throws: DNSPacketError.pointerLoop(at: 33, target: 33)) { try DNSPacket.parse(twoQuestionPacket(pointingTo: 33)) }
        #expect(throws: DNSPacketError.pointerLoop(at: 33, target: 42)) { try DNSPacket.parse(twoQuestionPacket(pointingTo: 42)) }
        #expect(throws: DNSPacketError.pointerLoop(at: 33, target: 5)) { try DNSPacket.parse(twoQuestionPacket(pointingTo: 5)) }
    }

    @Test func refusesTruncatedAndOverlongMessages() throws {
        #expect(throws: DNSPacketError.tooShort(seen: 2)) { try DNSPacket.parse([0x12, 0x34]) }
        let truncatedLabel = [UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(1) + be16(0) + be16(0) + be16(0) + [5] + [0x61, 0x62]
        #expect(throws: DNSPacketError.truncated(at: 12, needs: 6)) { try DNSPacket.parse(truncatedLabel) }
        let shortQuestion = [UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(1) + be16(0) + be16(0) + be16(0) + [0x00] + [0x00, 0x01]
        #expect(throws: DNSPacketError.truncated(at: 13, needs: 4)) { try DNSPacket.parse(shortQuestion) }
        var lyingRDLength = [UInt8]([0x4a, 0x3f, 0x81, 0x80]) + be16(1) + be16(1) + be16(0) + be16(0)
        lyingRDLength += [0x00] + be16(1) + be16(1) + [0x00] + be16(1) + be16(1) + [0x00, 0x00, 0x00, 0x3c] + be16(200)
        #expect(throws: DNSPacketError.truncated(at: 28, needs: 200)) { try DNSPacket.parse(lyingRDLength) }
        let huge = queryBytes(name: "a.test") + [UInt8](repeating: 0, count: DNSWire.maxMessageBytes)
        #expect(throws: DNSPacketError.oversized(seen: 65_560)) { try DNSPacket.parse(huge) }
        var longName = [UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(1) + be16(0) + be16(0) + be16(0)
        for _ in 0..<4 { longName.append(63); longName.append(contentsOf: [UInt8](repeating: UInt8(ascii: "a"), count: 63)) }
        #expect(throws: DNSPacketError.nameTooLong(seen: 256)) { try DNSPacket.parse(longName) }
    }

    @Test func refusesStructurallyImpossibleNames() throws {
        let prefix = [UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(1) + be16(0) + be16(0) + be16(0)
        #expect(throws: DNSPacketError.reservedLabelOctet(0x40)) { try DNSPacket.parse(prefix + [0x40, 0x00] + be16(1) + be16(1)) }
        let dotted: [UInt8] = prefix + [7] + [UInt8]("exa.mpl".utf8) + wireName("com") + be16(1) + be16(1)
        #expect(throws: DNSPacketError.embeddedDot) { try DNSPacket.parse(dotted) }
        #expect(throws: DNSPacketError.noQuestion) { try DNSPacket.parse([UInt8]([0x12, 0x34, 0x01, 0x00]) + be16(0) + be16(0) + be16(0) + be16(0)) }
    }


    @Test func nxdomainHasTheExpectedByteShape() throws {
        let bytes = queryBytes(name: "ads.example.com", id: 0xbeef)
        let reply = try DNSResponseBuilder.nxdomain(to: try DNSPacket.parse(bytes)).bytes()
        #expect([reply[0], reply[1]] == [0xbe, 0xef])
        #expect(reply[2] & 0x80 != 0)
        #expect(reply[3] & 0x0f == 0x03)
        #expect(Array(reply[4..<12]) == [0x00, 0x01, 0, 0, 0, 0, 0, 0])
        #expect(Array(reply.dropFirst(12)) == Array(bytes.dropFirst(12)))
        let parsed = try DNSPacket.parse(reply)
        #expect(parsed.isResponse && parsed.responseCode == .notExistent && parsed.records.isEmpty)
        #expect(parsed.recursionDesired && parsed.recursionAvailable)
    }

    @Test func refusedAndNoDataEchoTheQuestion() throws {
        let query = try DNSPacket.parse(queryBytes(name: "svc.example", qtype: 65))
        let refused = try DNSResponseBuilder.refused(to: query)
        #expect(refused.responseCode == .refused && refused.id == query.id)
        #expect(refused.questions == query.questions)
        let noData = try DNSResponseBuilder.noData(to: query)
        #expect(noData.responseCode == .noError && noData.records.isEmpty)
        #expect(Array(noData.bytes()).last == 0x01 && noData.questions.first?.type == .other(65))
    }

    @Test func builtResponsesParseBackToThemselves() throws {
        let query = try DNSPacket.parse(queryBytes(name: "home.lan"))
        let answer = try DNSResponseBuilder.answer(to: query, addresses: [Self.ip("192.0.2.7"), Self.ip("2001:db8::5")])
        let reparsed = try DNSPacket.parse(answer.bytes())
        #expect(reparsed == answer)
        #expect(reparsed.bytes() == answer.bytes())
        #expect(reparsed.records.compactMap(\.address).map(\.description) == ["192.0.2.7", "2001:db8::5"])
        #expect(reparsed.records.map(\.ttl) == [60, 60])
        #expect(reparsed.records.map(\.type) == [.a, .aaaa])
        let spelledOut = wireName("home.lan")
        let written = answer.bytes()
        let occurrences = stride(from: 0, through: written.count - spelledOut.count, by: 1).filter {
            Array(written[$0..<$0 + spelledOut.count]) == spelledOut
        }.count
        #expect(occurrences == 1 + answer.records.count)
        let nxdomain = try DNSResponseBuilder.nxdomain(to: query)
        let nxdomainAgain = try DNSPacket.parse(nxdomain.bytes())
        #expect(nxdomainAgain == nxdomain)
    }

    @Test func sinkholeAndHostsAnswersStayInTheAskedFamily() throws {
        let v4Only = DNSFirewallDecision.blocked(matched: "ads.example.com", action: .sinkhole([Self.ip("192.0.2.1")]))
        let both = DNSFirewallDecision.overridden([Self.ip("192.0.2.1"), Self.ip("2001:db8::1")])
        let askV4 = try DNSPacket.parse(queryBytes(name: "ads.example.com", qtype: 1))
        let askV6 = try DNSPacket.parse(queryBytes(name: "ads.example.com", qtype: 28))
        let askHTTPS = try DNSPacket.parse(queryBytes(name: "ads.example.com", qtype: 65))

        let servedV4Reply = try DNSResponseBuilder.response(for: v4Only, to: askV4)
        let servedV4 = try #require(servedV4Reply)
        #expect(servedV4.responseCode == .noError && servedV4.records.count == 1)
        #expect(servedV4.records.first?.address?.description == "192.0.2.1")
        let declinedV6Reply = try DNSResponseBuilder.response(for: v4Only, to: askV6)
        let declinedV6 = try #require(declinedV6Reply)
        #expect(declinedV6.responseCode == .noError && declinedV6.records.isEmpty)
        let httpsReply = try DNSResponseBuilder.response(for: v4Only, to: askHTTPS)
        #expect(httpsReply?.records.isEmpty == true)
        let servedV6Reply = try DNSResponseBuilder.response(for: both, to: askV6)
        let servedV6 = try #require(servedV6Reply)
        #expect(servedV6.records.compactMap(\.address).map(\.description) == ["2001:db8::1"])
        let blockedReply = try DNSResponseBuilder.response(
            for: .blocked(matched: "ads.example.com", action: .nxdomain), to: askV4)
        let blocked = try #require(blockedReply)
        #expect(blocked.responseCode == .notExistent)
        let forwardReply = try DNSResponseBuilder.response(for: .forward, to: askV4)
        #expect(forwardReply == nil)
    }


    @Test func blockedSuffixesMatchOnLabelBoundariesOnly() throws {
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ADS.Example.com."])
        #expect(policy.blockedSuffix(for: "sub.ads.example.com") == "ads.example.com")
        #expect(policy.isBlocked("ads.example.com"))
        #expect(policy.isBlocked("A.X.ADS.example.COM."))
        #expect(policy.isBlocked("notads.example.com") == false)
        #expect(policy.isBlocked("ads.example.co") == false)
        let omp = DNSFirewallPolicy(blockedSuffixes: ["omp.com"])
        #expect(omp.isBlocked("x.omp.com") && omp.isBlocked("omp.com"))
        #expect(omp.isBlocked("example.com") == false)
        #expect(omp.isBlocked("comp.com") == false)
        let broadened = DNSFirewallPolicy(blockedSuffixes: ["ADS.Example.com.", "example.com"])
        #expect(broadened.blockedSuffix(for: "a.ads.example.com") == "ads.example.com")
        #expect(broadened.blockedSuffix(for: "a.example.com") == "example.com")
    }

    @Test func rejectsUselessBlocklistEntries() {
        let policy = DNSFirewallPolicy(blockedSuffixes: ["local", "not a domain", "-bad.example", "exa mple.com", ""])
        for name in ["local", "x.local", "not a domain", "-bad.example", "exa mple.com", "mple.com", ""] { #expect(policy.isBlocked(name) == false) }
    }

    @Test func hostsOverrideBeatsTheBlocklistAndIsScopedToItsProfile() throws {
        let sink = Self.ip("192.0.2.1")
        let policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example.com", "example.com"])
        #expect(policy.evaluate(name: "ads.example.com", activeProfile: "Home")
                == .blocked(matched: "ads.example.com", action: .nxdomain))
        var home = policy
        let overridden = home.setOverride(name: "Ads.Example.com.", addresses: [sink], profile: "Home")
        #expect(overridden)
        #expect(home.evaluate(name: "ads.example.com", activeProfile: "Home") == .overridden([sink]))
        #expect(home.evaluate(name: "ads.example.com", activeProfile: "Work")
                == .blocked(matched: "ads.example.com", action: .nxdomain))
        let parentOverride = home.setOverride(name: "example.com", addresses: [sink], profile: "Home")
        #expect(parentOverride)
        #expect(home.evaluate(name: "www.example.com", activeProfile: "Home")
                == .blocked(matched: "example.com", action: .nxdomain))
        #expect(Set(home.overrides(forProfile: "Home").keys) == ["ads.example.com", "example.com"])
        #expect(home.overrides(forProfile: "Work").isEmpty)
        home.removeOverride(named: "example.com", profile: "Home")
        #expect(home.overrides(forProfile: "Home")["example.com"] == nil)
        let removed = home.setOverride(name: "ads.example.com", addresses: [], profile: "Home")
        #expect(removed)
        #expect(home.evaluate(name: "ads.example.com", activeProfile: "Home")
                == .blocked(matched: "ads.example.com", action: .nxdomain))
    }

    @Test func policyAnswersQueriesAndForwardsTheRest() throws {
        var policy = DNSFirewallPolicy(blockedSuffixes: ["tracker.example"],
                                       blockAction: .sinkhole([Self.ip("192.0.2.1")]))
        let query = try DNSPacket.parse(queryBytes(name: "sub.tracker.example"))
        #expect(policy.evaluate(query, activeProfile: "Home")
                == .blocked(matched: "tracker.example", action: .sinkhole([Self.ip("192.0.2.1")])))
        let mail = try DNSPacket.parse(queryBytes(name: "mail.example.org"))
        #expect(policy.evaluate(mail, activeProfile: "Home") == .forward)
        let reply = try DNSResponseBuilder.nxdomain(to: mail)
        #expect(policy.evaluate(reply, activeProfile: "Home") == .forward)
        #expect(DNSFirewallPolicy(blockAction: .sinkhole([])).blockAction == .nxdomain)
        let badName = policy.setOverride(name: "not a host", addresses: [Self.ip("192.0.2.1")], profile: "Home")
        let printer = policy.setOverride(name: "printer.local", addresses: [Self.ip("192.168.1.40")], profile: "Home")
        #expect(badName == false)
        #expect(printer)
        #expect(policy.evaluate(name: "printer.local", activeProfile: "Home") == .overridden([Self.ip("192.168.1.40")]))
        let filled = (0...DNSFirewallPolicy.maxOverridesPerProfile).map { "host\($0).example" }
        var crowded = DNSFirewallPolicy()
        let accepted = filled.filter { crowded.setOverride(name: $0, addresses: [Self.ip("192.0.2.1")], profile: "Home") }
        #expect(accepted.count == DNSFirewallPolicy.maxOverridesPerProfile)
        #expect(crowded.overrides(forProfile: "Home").count == DNSFirewallPolicy.maxOverridesPerProfile)
    }


    @Test func upstreamsParseAndValidateOneLineEach() throws {
        let plain = try #require(DNSUpstream.parse("1.1.1.1"))
        #expect(plain.kind == .plain(host: "1.1.1.1", port: 53))
        let custom = try #require(DNSUpstream.parse("  resolver.example:5353  "))
        #expect(custom.kind == .plain(host: "resolver.example", port: 5353))
        let dot = try #require(DNSUpstream.parse("dns.quad9.net:853"))
        #expect(dot.kind == .dot(host: "dns.quad9.net", port: 853))
        let doh = try #require(DNSUpstream.parse("https://dns.google/dns-query"))
        #expect(doh.host == "dns.google" && doh.port == nil)
        #expect(DNSUpstream.parse("http://dns.google/dns-query") == nil)
        #expect(DNSUpstream.parse("dns.google:0") == nil)
        #expect(DNSUpstream.parse("dns.google:70000") == nil)
        #expect(DNSUpstream.parse("two words.example") == nil)
        #expect(DNSUpstream.parse("") == nil)
        #expect(DNSUpstream.parse("https://") == nil)
        #expect(DNSUpstream.parse("::1") == nil)
        #expect(DNSUpstream(.plain(host: String(repeating: "a", count: 300), port: 53)) == nil)
        #expect(DNSUpstream(.plain(host: "x.example", port: 0)) == nil)
        #expect(DNSUpstream(.dot(host: "::1", port: 853)) != nil)
        #expect(DNSUpstream.cloudflare.description == "Cloudflare (DoH https://1.1.1.1/dns-query)")
    }

    @Test func upstreamSetIsBoundedAndOrderedForFailover() throws {
        let a = DNSUpstream.cloudflare, b = DNSUpstream.quad9, c = DNSUpstream.google
        let set = try #require(DNSUpstreamSet([a, b, c]))
        #expect(set.primary == a)
        #expect(set.next(after: a) == b && set.next(after: b) == c)
        #expect(set.next(after: c) == a)
        #expect(set.next(after: nil) == a)
        #expect(DNSUpstreamSet([]) == nil)
        #expect(DNSUpstreamSet([a, b, c, DNSUpstream.cloudflareFamily, DNSUpstream.google]) == nil)
        #expect(DNSUpstreamSet([a, b, a]) == nil)
        let parsed = DNSUpstreamSet.parse("https://1.1.1.1/dns-query\nbad host\ndns.google:5053\n\n")
        #expect(parsed.accepted == ["https://1.1.1.1/dns-query", "dns.google:5053"])
        #expect(parsed.rejected == ["bad host"])
        #expect(parsed.set?.upstreams.count == 2)
        #expect(parsed.set?.description.contains("→") == true)
    }
}

@Suite("DNS record type blocking") struct DNSRecordTypeBlockingTests {
    private func query(_ name: String, _ type: UInt16) throws -> DNSPacket {
        try DNSPacket(id: 7, flags: 0x0100, questions: [DNSQuestion(name: name, type: DNSRecordType(rawValue: type))])
    }

    @Test func aRefusedTypeGetsNoDataAndOtherTypesPass() throws {
        let policy = DNSFirewallPolicy(blockedTypes: [16])
        let txt = try query("example.com", 16)
        let decision = policy.evaluate(txt, activeProfile: "default")
        #expect(decision == .blocked(matched: "TXT records", action: .noData))
        let reply = try #require(try DNSResponseBuilder.response(for: decision, to: txt))
        #expect(reply.responseCode == .noError && reply.records.isEmpty && reply.id == 7)
        #expect(policy.evaluate(try query("example.com", 1), activeProfile: "default") == .forward)
    }

    @Test func aHostsOverrideStillWins() throws {
        let address = try #require(IPAddress("10.0.0.1"))
        let policy = DNSFirewallPolicy(overridesByProfile: ["default": ["nas.example": [address]]], blockedTypes: [28])
        #expect(policy.evaluate(try query("nas.example", 28), activeProfile: "default") == .overridden([address]))
    }

    @Test func settingsFromAnEarlierBuildStillDecode() throws {
        let old = Data(#"{"blockedSuffixes":[],"overrides":[],"sinkholeAddress":"","upstream":""}"#.utf8)
        #expect(try #require(DNSProxySettings(data: old)).policy.blockedTypes.isEmpty)
        let new = try #require(DNSProxySettings(blockedTypes: [65]).encoded())
        #expect(DNSProxySettings(data: new)?.policy.blockedTypes == [65])
    }

    @Test("Every address comes back in its order, however many there are", arguments: [0, 1, 4, 5, 3000])
    func manyAddresses(count: Int) {
        let addresses = (0..<count).map { n in IPAddress(n % 3 == 0 ? "2001:db8::\(String(n + 1, radix: 16))" : "10.1.\(n / 250).\(n % 250 + 1)")! }
        var policy = DNSFirewallPolicy(blockedSuffixes: ["ads.example"], blockAction: .sinkhole(addresses))
        policy.setOverride(name: "nas.example", addresses: addresses, profile: "p")
        #expect(policy.evaluate(name: "x.ads.example", activeProfile: "p") == .blocked(matched: "ads.example", action: count == 0 ? .nxdomain : .sinkhole(addresses)))
        #expect(policy.evaluate(name: "nas.example", activeProfile: "p") == (count == 0 ? .forward : .overridden(addresses)))
        #expect(policy.overrides(forProfile: "p")["nas.example"] == (count == 0 ? nil : addresses))
    }
}
