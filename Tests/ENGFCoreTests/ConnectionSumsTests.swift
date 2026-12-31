import Foundation
import Testing
@testable import ENGFCore

@Suite("Connections added up") struct ConnectionSumsTests {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private func connection(_ app: String, _ host: String?, ip: String, place: String? = nil, sent: UInt64 = 10, count: Int = 1, denied: Bool = false,
                            age: TimeInterval = 60) -> Connection {
        let geo = place.map { GeoLocation(city: $0, country: "Germany", countryCode: "DE", latitude: 52, longitude: 13) }
        return Connection(app: AppIdentity(name: app, bundleID: app, path: "/\(app)", signing: CodeSigning(kind: .adHoc)),
                          endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp, geo: geo), bytesSent: sent, bytesReceived: 100, connectionCount: count,
                          firstSeen: now.addingTimeInterval(-age), lastSeen: now,
                          verdict: Verdict(action: denied ? .deny : .allow, source: .modeDefault(.silentAllow), reason: "test")).reported()
    }

    @Test func eachPropertyHasItsOwnSums() {
        let sums = ConnectionSums([
            connection("a", "x.example", ip: "203.0.113.1", place: "Berlin", count: 3),
            connection("b", "x.example", ip: "203.0.113.2", place: "Munich", count: 2, denied: true),
            connection("a", nil, ip: "192.168.1.5"),
        ])
        #expect(sums.by(.all).map(\.connections) == [6] && sums.by(.all)[0].denied == 2)
        #expect(sums.by(.app).map(\.sample.app.name) == ["a", "b"])
        let peers = sums.by(.peer)
        #expect(peers.map(\.sample.endpoint.displayHost) == ["x.example", "192.168.1.5"])
        #expect(peers.map(\.applications) == [2, 1] && peers.map(\.isLocal) == [false, true])
        #expect(sums.by(.place).map { $0.sample.endpoint.geo?.city } == ["Berlin", "Munich"])
        #expect(sums.by(.country).map(\.bytes) == [220])
        #expect(sums.by(.peer, .address).count == 3 && sums.by(.port).count == 1)
    }

    @Test func aPeriodLimitsWhatBeganBeforeIt() {
        let old = connection("a", "x.example", ip: "203.0.113.1", sent: 900, count: 50, age: 9 * 86_400)
        let totals = ConnectionTotals(), traffic = FlowTraffic(), list = ConnectionList([old])
        totals.put(list)
        traffic.record([(old.id, 7, 5)], opened: [old.id: 2], at: now)
        func sum(_ counts: Bool) -> ConnectionSums.Sum {
            ConnectionSums(list, in: totals, period: .init(traffic, .hour, from: now.addingTimeInterval(-86_400), countsOpenings: counts)).by(.all)[0]
        }
        #expect(sum(true).bytesSent == 5 && sum(true).bytesReceived == 7 && sum(true).connections == 2)
        #expect(sum(false).connections == 50)
    }

    @Test func loopbackAndForgottenConnectionsAreLeftOut() {
        var here = connection("a", "ads.example", ip: "127.0.0.1")
        here.id += " here"
        let there = connection("a", "ads.example", ip: "203.0.113.1")
        #expect(ConnectionSums([here, there]).by(.peer, skipsLoopback: true).map(\.flows) == [1])
        let totals = ConnectionTotals()
        totals.put([there])
        #expect(ConnectionSums(ConnectionList([here, there]), in: totals).by(.all).map(\.flows) == [1])
        #expect(ConnectionSums([]).by(.all).isEmpty)
    }
}
