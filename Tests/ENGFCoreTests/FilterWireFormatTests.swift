import Foundation
import Testing
@testable import ENGFCore

@Suite struct FilterWireFormatTests {
    static func object(_ data: Data?) -> NSObject? {
        data.flatMap { try? JSONSerialization.jsonObject(with: $0, options: [.fragmentsAllowed]) as? NSObject }
    }

    static func same(_ value: some Encodable, _ json: String) -> Bool {
        let encoded = object(FilterIPC.encode(value)), expected = object(Data(json.utf8))
        return encoded != nil && encoded == expected
    }

    @Test func eventsKeepTheirShape() throws {
        let at = Date(timeIntervalSinceReferenceDate: 100)
        let id = try #require(UUID(uuidString: "00000000-0000-0000-0000-0000000000AB"))
        #expect(Self.same(FilterIPC.Event.traffic(id: "c", bytesSent: 1, bytesReceived: 2, at: at),
                          #"{"traffic":{"id":"c","bytesSent":1,"bytesReceived":2,"at":100}}"#))
        #expect(Self.same(FilterIPC.Event.closed(id: "c", at: at), #"{"closed":{"id":"c","at":100}}"#))
        #expect(Self.same(FilterIPC.Event.appSample(appID: "a", bytesIn: 3, bytesOut: 4, at: at),
                          #"{"appSample":{"appID":"a","bytesIn":3,"bytesOut":4,"at":100}}"#))
        #expect(Self.same(FilterIPC.Event.alertClosed(id: id), #"{"alertClosed":{"id":"00000000-0000-0000-0000-0000000000AB"}}"#))
    }

    @Test func eventsOfAnOlderBuildAreRead() throws {
        let json = #"[{"traffic":{"id":"c","bytesSent":1,"bytesReceived":2,"at":100}},{"closed":{"id":"c","at":100}},"#
            + #"{"alertClosed":{"id":"00000000-0000-0000-0000-0000000000AB"}}]"#
        let events = try #require(FilterIPC.decode([FilterIPC.Event].self, from: Data(json.utf8)))
        #expect(events.count == 3)
        guard case .traffic(let id, let sent, let received, let at) = events[0] else { Issue.record("not traffic"); return }
        #expect(id == "c" && sent == 1 && received == 2 && at == Date(timeIntervalSinceReferenceDate: 100))
        guard case .closed = events[1], case .alertClosed = events[2] else { Issue.record("not closed"); return }
    }

    @Test func addressesTravelAsText() {
        #expect(Self.same(IPAddress("::ffff:10.0.0.1")!, #""10.0.0.1""#))
        #expect(Self.same(CIDR("2001:db8::1/32")!, #""2001:db8::/32""#))
        #expect(Self.same(CIDR("192.0.2.7")!, #""192.0.2.7""#))
        #expect(FilterIPC.decode(CIDR.self, from: Data(#""10.0.0.0/33""#.utf8)) == nil)
        #expect(FilterIPC.decode(IPAddress.self, from: Data(#""fe80::1%en0""#.utf8))?.description == "fe80::1")
    }

    @Test func aConfigurationUpdateKeepsItsShape() throws {
        var shipping = BlocklistShipping()
        let update = shipping.update(for: RuleEngine.Configuration(groups: [], mode: .alert))
        let object = try #require(Self.object(FilterIPC.encode(update)) as? [String: Any])
        #expect(Set(object.keys) == ["configuration", "contents"])
        let version = BlocklistVersion(id: UUID(uuidString: "00000000-0000-0000-0000-000000000001")!,
                                       updatedAt: Date(timeIntervalSinceReferenceDate: 5), count: 2)
        #expect(Self.same(version, #"{"id":"00000000-0000-0000-0000-000000000001","updatedAt":5,"count":2}"#))
    }
}
