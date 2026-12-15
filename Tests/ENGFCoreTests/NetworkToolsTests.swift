import Foundation
import Testing
@testable import ENGFCore

@Suite("Latency summary") struct LatencySummaryTests {
    @Test func oddCountMedianIsTheMiddleAnswer() {
        let summary = LatencySummary(samples: [30, 10, 20], failures: 0)
        #expect(summary.median == 20)
        #expect(summary.minimum == 10)
        #expect(summary.worst == 30)
        #expect(summary.average == 20)
    }

    @Test func evenCountMedianIsTheMeanOfTheMiddleTwo() {
        #expect(LatencySummary(samples: [10, 40, 20, 30], failures: 0).median == 25)
    }

    @Test func jitterIsTheMeanDifferenceBetweenNeighbours() {
        let jitter = LatencySummary(samples: [10, 20, 15, 35], failures: 0).jitter
        #expect(jitter != nil && abs(jitter! - 35.0 / 3) < 1e-9)
        #expect(LatencySummary(samples: [10], failures: 0).jitter == nil)
    }

    @Test func percentileUsesTheNearestRank() {
        let summary = LatencySummary(samples: Array(stride(from: 1.0, through: 20.0, by: 1)), failures: 0)
        #expect(summary.percentile(0.95) == 19)
        #expect(summary.percentile(1) == 20)
        #expect(summary.percentile(0) == 1)
    }

    @Test func lossCountsTriesWithoutAnAnswer() {
        let summary = LatencySummary(samples: [1, 2, 3], failures: 1)
        #expect(summary.attempts == 4)
        #expect(summary.lossPercent == 25)
        #expect(LatencySummary.empty.lossPercent == nil)
        #expect(LatencySummary.empty.median == nil)
    }

    @Test func formattingKeepsOneDecimalBelowAHundred() {
        #expect(LatencyFormat.milliseconds(12.34) == "12.3 ms")
        #expect(LatencyFormat.milliseconds(120.4) == "120 ms")
        #expect(LatencyFormat.milliseconds(nil) == "-")
        #expect(LatencyFormat.percent(25) == "25%")
        #expect(LatencyFormat.percent(12.5) == "12.5%")
    }
}

@Suite("DNS benchmark candidates") struct DNSBenchmarkCandidateTests {
    @Test func listsSystemResolversPresetsAndCustomAddressesOnce() {
        let built = DNSBenchmarkCandidate.build(systemResolvers: ["192.168.1.1", "fe80::1%en0", "1.1.1.1"],
                                                custom: ["9.9.9.9", "192.168.1.1", "not a resolver", "https://dns.google/dns-query"])
        let ids = built.candidates.map(\.id)
        #expect(ids.first == "192.168.1.1")
        #expect(!ids.contains { $0.contains("%") })
        #expect(ids.filter { $0 == "192.168.1.1" }.count == 1)
        #expect(ids.filter { $0 == "https://dns.google/dns-query" }.count == 1)
        #expect(ids.contains("9.9.9.9"))
        #expect(built.rejected == ["not a resolver"])
        #expect(built.candidates.filter { $0.source == .preset }.count == DNSResolverPreset.all.count + DNSBenchmarkResolvers.all.count - 1)
        #expect(ids.contains("86.54.11.100") && ids.contains("9.9.9.10"))
    }

    @Test func everyPublicResolverIsAPlainAddressListedOnce() {
        let addresses = DNSBenchmarkResolvers.all.map(\.address)
        #expect(Set(addresses).count == addresses.count)
        #expect(Set(DNSBenchmarkResolvers.all.map(\.name)).count == addresses.count)
        for address in addresses {
            #expect(IPAddress(address) != nil, "\(address)")
            #expect(DNSUpstream.parse(address).map(DNSBenchmarkCandidate.address(of:)) == address, "\(address)")
        }
    }

    @Test func theAddressIsWhatTheUpstreamSettingTakes() {
        let built = DNSBenchmarkCandidate.build(systemResolvers: [], presets: [], publicResolvers: [], custom: ["10.0.0.53:5353", "dns.example:853", "https://dns.example/dns-query"])
        #expect(built.candidates.map(\.address) == ["10.0.0.53:5353", "dns.example:853", "https://dns.example/dns-query"])
        #expect(built.candidates.map(\.transport) == ["Plain", "DoT", "DoH"])
        for candidate in built.candidates { #expect(DNSUpstream.parse(candidate.address) != nil) }
    }
}

@Suite("DNS benchmark plan") struct DNSBenchmarkPlanTests {
    @Test func askedNamesAreFixedAndUncachedLabelsAreFresh() {
        let counter = Counter()
        let steps = DNSBenchmarkPlan.steps(label: { "r\(counter.next())" })
        #expect(steps.filter { $0.kind == .warmUp }.count == DNSBenchmarkPlan.cachedNames.count)
        #expect(steps.filter { $0.kind == .cached }.count == DNSBenchmarkPlan.cachedNames.count * DNSBenchmarkPlan.cachedRounds)
        let uncached = steps.filter { $0.kind == .uncached }.map(\.name)
        #expect(uncached.count == DNSBenchmarkPlan.uncachedDomains.count * DNSBenchmarkPlan.uncachedRounds)
        #expect(Set(uncached).count == uncached.count)
        for name in steps.filter({ $0.kind != .uncached }).map(\.name) { #expect(DNSBenchmarkPlan.cachedNames.contains(name)) }
        for name in uncached { #expect(DNSBenchmarkPlan.uncachedDomains.contains { name.hasSuffix(".\($0)") }) }
        #expect(uncached.first == "r0.wikipedia.org")
    }

    @Test func randomLabelsAreValidAndDifferent() {
        let labels = (0..<20).map { _ in DNSBenchmarkPlan.randomLabel() }
        #expect(Set(labels).count == 20)
        for label in labels { #expect(DomainName.isValid("\(label).example.com")) }
    }
}

private final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0
    func next() -> Int { lock.lock(); defer { lock.unlock() }; value += 1; return value - 1 }
}

private final class Asked: @unchecked Sendable {
    private let lock = NSLock()
    private var names: [String] = []
    func add(_ name: String) { lock.lock(); names.append(name); lock.unlock() }
    var all: [String] { lock.lock(); defer { lock.unlock() }; return names }
}

private struct FakeResolver: DNSQueryTransport {
    var failing: Set<String> = []
    var serverFailure: Set<String> = []
    let asked = Asked()

    func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
        let packet = try DNSPacket.parse(query)
        let name = packet.question?.name ?? ""
        asked.add(name)
        if failing.contains(upstream.host ?? "") { throw DNSQueryTransportError.timedOut }
        var bytes = [UInt8](query)
        bytes[2] = 0x81
        if serverFailure.contains(upstream.host ?? "") { bytes[3] = 0x82; return Data(bytes) }
        let exists = DNSBenchmarkPlan.cachedNames.contains(name)
        bytes[3] = exists ? 0x80 : 0x83
        if exists {
            bytes[7] = 1
            bytes += [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, UInt8(name.utf8.count)]
        }
        return Data(bytes)
    }
}

private struct FakeConnector: DNSBenchmarkConnector {
    func connectTime(to address: IPAddress, port: UInt16) async -> Double? { port == 443 ? Double(address.bytes[3]) : nil }
}

@Suite("DNS benchmark") struct DNSBenchmarkTests {
    private func candidate(_ address: String) -> DNSBenchmarkCandidate {
        DNSBenchmarkCandidate.build(systemResolvers: [], presets: [], publicResolvers: [], custom: [address]).candidates[0]
    }

    @Test func countsCachedAndUncachedAnswersAndTreatsNXDOMAINAsAnAnswer() async {
        let transport = FakeResolver()
        let benchmark = DNSBenchmark(transport: transport, connector: nil)
        let result = await benchmark.measure(candidate("10.0.0.1"))
        #expect(result.cached.samples.count == 6 && result.cached.failures == 0)
        #expect(result.uncached.samples.count == 9 && result.uncached.failures == 0)
        #expect(result.connect == nil)
        #expect(result.sortMedian == result.uncached.median)
        let fixed = Set(DNSBenchmarkPlan.cachedNames)
        let asked = transport.asked.all
        #expect(asked.filter { fixed.contains($0) }.count == 9)
        #expect(asked.count == 18)
    }

    @Test func aResolverThatNeverAnswersIsGivenUpOnAfterThreeTries() async {
        let transport = FakeResolver(failing: ["10.0.0.2"])
        let result = await DNSBenchmark(transport: transport).measure(candidate("10.0.0.2"))
        #expect(result.cached.samples.isEmpty && result.cached.failures == 6)
        #expect(result.uncached.samples.isEmpty && result.uncached.failures == 9)
        #expect(transport.asked.all.count == DNSBenchmarkPlan.giveUpAfter)
        #expect(result.sortMedian == .infinity)
    }

    @Test func serverFailureIsNotAnAnswer() async {
        let result = await DNSBenchmark(transport: FakeResolver(serverFailure: ["10.0.0.3"])).measure(candidate("10.0.0.3"))
        #expect(result.failures == 15)
    }

    @Test func connectTimeIsMeasuredToEachDistinctReturnedAddress() async {
        let benchmark = DNSBenchmark(transport: FakeResolver(), connector: FakeConnector())
        let result = await benchmark.measure(candidate("10.0.0.1"))
        let expected = DNSBenchmarkPlan.cachedNames.map { Double($0.utf8.count) }
        #expect(result.connect?.samples == expected)
        #expect(result.connect?.failures == 0)
    }

    @Test func runKeepsTheOrderOfTheCandidatesAndReportsProgress() async {
        let candidates = (1...6).map { candidate("10.0.1.\($0)") }
        let reported = Counter()
        let results = await DNSBenchmark(transport: FakeResolver(failing: ["10.0.1.3"])).run(candidates) { _ in _ = reported.next() }
        #expect(results.map(\.id) == candidates.map(\.id))
        #expect(results[2].failures == 15)
        #expect(results[0].failures == 0)
        #expect(reported.next() == 6)
    }

    @Test func aReplyWithAnotherIdentifierIsAFailure() async {
        struct Wrong: DNSQueryTransport {
            func send(_ query: Data, to upstream: DNSUpstream) async throws -> Data {
                var bytes = [UInt8](query)
                bytes[0] ^= 0xff
                bytes[2] = 0x81
                return Data(bytes)
            }
        }
        let result = await DNSBenchmark(transport: Wrong()).measure(candidate("10.0.0.4"))
        #expect(result.cached.samples.isEmpty)
    }
}

@Suite("ICMP echo") struct ICMPEchoTests {
    @Test func checksumOfARequestVerifiesToZero() {
        let packet = ICMPEcho.request(identifier: 0x1234, sequence: 7)
        #expect(ICMPEcho.checksum(packet) == 0)
        #expect(packet[0] == 8 && packet[4] == 0x12 && packet[5] == 0x34 && packet[7] == 7)
    }

    @Test func checksumMatchesTheKnownExample() {
        #expect(ICMPEcho.checksum([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]) == 0x220d)
    }

    @Test func aReplyIsFoundWithAndWithoutTheIPHeader() {
        var reply = ICMPEcho.request(identifier: 1, sequence: 300)
        reply[0] = 0
        #expect(ICMPEcho.replySequence(in: reply, identifier: 1) == 300)
        let header: [UInt8] = [0x45, 0, 0, 36, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]
        #expect(ICMPEcho.replySequence(in: header + reply, identifier: 1) == 300)
    }

    @Test func anEchoRequestOrAnotherPayloadIsNotOurReply() {
        let request = ICMPEcho.request(identifier: 1, sequence: 1)
        #expect(ICMPEcho.replySequence(in: request, identifier: 1) == nil)
        var other = request
        other[0] = 0
        other[8] = 0x41
        #expect(ICMPEcho.replySequence(in: other, identifier: 1) == nil)
        #expect(ICMPEcho.replySequence(in: [0, 0, 0], identifier: 1) == nil)
    }

    @Test func aReplyToAnotherSessionIsNotOurs() {
        var reply = ICMPEcho.request(identifier: 2, sequence: 5)
        reply[0] = 0
        #expect(ICMPEcho.replySequence(in: reply, identifier: 1) == nil)
        reply[4] = 0; reply[5] = 1
        #expect(ICMPEcho.replySequence(in: reply, identifier: 1) == nil)
        #expect(ICMPEcho.replySequence(in: reply, identifier: 2) == 5)
    }
}

@Suite("Ping targets") struct PingTargetTests {
    @Test func buildsRouterInternetResolverAndCustomOnce() {
        let targets = PingTarget.build(gateway: "192.168.1.1", resolvers: ["fe80::1", "192.168.1.1", "8.8.8.8"], custom: " 1.1.1.1 ")
        #expect(targets.map(\.address) == ["192.168.1.1", "1.1.1.1", "8.8.8.8"])
        #expect(targets.map(\.role) == [.gateway, .internet, .resolver])
    }

    @Test func withoutAGatewayOnlyTheInternetHostRemains() {
        #expect(PingTarget.build(gateway: nil, resolvers: ["2001:db8::1"], custom: nil).map(\.address) == ["1.1.1.1"])
        #expect(PingTarget.build(gateway: "fe80::1", resolvers: [], custom: "nope").map(\.address) == ["1.1.1.1"])
    }

    @Test func onlyDottedIPv4IsAccepted() {
        #expect(PingTarget.isIPv4("10.1.2.3"))
        #expect(!PingTarget.isIPv4("example.com"))
        #expect(!PingTarget.isIPv4("::1"))
    }
}

@Suite("Wi-Fi status") struct WiFiStatusTests {
    private func status(rssi: Int, noise: Int, connected: Bool = true) -> WiFiStatus {
        WiFiStatus(interfaceName: "en0", isPoweredOn: true, ssid: nil, isConnected: connected, rssi: rssi, noise: noise, channel: 36,
                   band: .ghz5, channelWidth: 80, transmitRate: 866, phyMode: "802.11ac", security: "WPA2 Personal")
    }

    @Test func snrIsSignalMinusNoise() {
        #expect(status(rssi: -55, noise: -92).snr == 37)
        #expect(status(rssi: -55, noise: 0).snr == nil)
    }

    @Test func qualityFollowsTheSnr() {
        #expect(status(rssi: -50, noise: -92).quality == .excellent)
        #expect(status(rssi: -60, noise: -92).quality == .good)
        #expect(status(rssi: -75, noise: -92).quality == .fair)
        #expect(status(rssi: -85, noise: -92).quality == .poor)
        #expect(status(rssi: -60, noise: 0).quality == .good)
        #expect(status(rssi: 0, noise: 0, connected: false).quality == nil)
    }
}

@Suite("Network tools on the real network", .enabled(if: ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1"))
struct NetworkToolsLiveTests {
    @Test func loopbackAnswersAnUnprivilegedPing() throws {
        let session = try PingSession(target: PingTarget(role: .custom, address: "127.0.0.1"))
        let sample = session.ping(sequence: 1)
        #expect(sample.milliseconds != nil)
    }

    @Test func aPublicResolverAnswersTheBenchmark() async {
        let candidate = DNSBenchmarkCandidate.build(systemResolvers: [], presets: [], publicResolvers: [], custom: ["1.1.1.1"]).candidates[0]
        let result = await DNSBenchmark(connector: NetworkBenchmarkConnector()).measure(candidate)
        #expect(result.cached.samples.count > 0)
    }
}
