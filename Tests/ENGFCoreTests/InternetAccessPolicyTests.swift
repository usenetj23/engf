import Foundation
import Testing
@testable import ENGFCore

@Suite("Internet Access Policy") struct InternetAccessPolicyTests {
    static let json = """
    {"DeveloperName":"Example Inc.","ApplicationDescription":"A notes app.","Website":"https://example.com",
     "Connections":[
       {"Host":"sync.example.com, *.cdn.example.com","NetworkProtocol":"TCP","Port":"443, 8000-8010","Relevance":"Essential",
        "Purpose":"Syncs your notes.","DenyConsequences":"If you deny these connections, notes are not synced."},
       {"Host":"updates.example.com","Purpose":"Looks for updates."},
       {"Host":"10.1.0.0/16","IsIncoming":true,"Purpose":"Talks to your other devices."},
       {"Host":"*","Purpose":"Anything else."}
     ],
     "Services":[{"Identifier":"com.apple.MapKit","Name":"MapKit","Purpose":"Shows maps."}]}
    """

    func policy() throws -> InternetAccessPolicy { try #require(InternetAccessPolicy(data: Data(Self.json.utf8))) }

    @Test func readsTheDocumentedKeys() throws {
        let p = try policy()
        #expect(p.developerName == "Example Inc." && p.applicationDescription == "A notes app.")
        #expect(p.connections.count == 4 && p.services.map(\.name) == ["MapKit"])
        #expect(p.connections[0].relevance == .essential && p.connections[1].relevance == .normal)
    }

    @Test func aPropertyListReadsTheSame() throws {
        let object = try JSONSerialization.jsonObject(with: Data(Self.json.utf8))
        let plist = try PropertyListSerialization.data(fromPropertyList: object, format: .xml, options: 0)
        #expect(InternetAccessPolicy(data: plist) == (try policy()))
    }

    @Test func aHostAndItsPortAndProtocolMatchTheEntryThatNamesThem() throws {
        let p = try policy()
        let hit = p.entry(host: "sync.example.com", ip: "203.0.113.5", port: 8005, transport: .tcp, incoming: false)
        #expect(hit?.purpose == "Syncs your notes." && hit?.relevance == .essential)
        #expect(p.entry(host: "sync.example.com", ip: "203.0.113.5", port: 80, transport: .tcp, incoming: false)?.purpose == "Anything else.")
        #expect(p.entry(host: "sync.example.com", ip: "203.0.113.5", port: 443, transport: .udp, incoming: false)?.purpose == "Anything else.")
        #expect(p.entry(host: "sync.example.com", ip: "203.0.113.5", port: 443, transport: .quic, incoming: false)?.purpose == "Anything else.")
    }

    @Test func aDomainEntryCoversItsSubdomainsAndTheDomain() throws {
        let p = try policy()
        #expect(p.entry(host: "a.b.cdn.example.com", ip: "203.0.113.5", port: 443, transport: .tcp, incoming: false)?.purpose == "Syncs your notes.")
        #expect(p.entry(host: "cdn.example.com", ip: "203.0.113.5", port: 443, transport: .tcp, incoming: false)?.purpose == "Syncs your notes.")
        #expect(p.entry(host: "evilcdn.example.com", ip: "203.0.113.5", port: 443, transport: .tcp, incoming: false)?.purpose == "Anything else.")
    }

    @Test func directionAndAddressRangesAreRespected() throws {
        let p = try policy()
        #expect(p.entry(host: nil, ip: "10.1.2.3", port: 5000, transport: .tcp, incoming: true)?.purpose == "Talks to your other devices.")
        #expect(p.entry(host: nil, ip: "10.1.2.3", port: 5000, transport: .tcp, incoming: false)?.purpose == "Anything else.")
    }

    @Test func theCatchAllNeverBeatsAnEntryThatNamesTheHost() throws {
        let p = try policy()
        #expect(p.entry(host: "updates.example.com", ip: "203.0.113.6", port: 443, transport: .tcp, incoming: false)?.purpose == "Looks for updates.")
    }

    @Test func textsAreCleanedAndBounded() throws {
        let long = String(repeating: "x", count: 5_000)
        let p = try #require(InternetAccessPolicy(data: Data("{\"ApplicationDescription\":\"a\\u0007b\",\"Connections\":[{\"Host\":\"h.example\",\"Purpose\":\"\(long)\"}]}".utf8)))
        #expect(p.applicationDescription == "ab")
        #expect(p.connections[0].purpose.count <= InternetAccessPolicy.maxText)
    }

    @Test func notAPolicyIsRefused() {
        #expect(InternetAccessPolicy(data: Data("[]".utf8)) == nil)
        #expect(InternetAccessPolicy(data: Data("{}".utf8)) == nil)
        #expect(InternetAccessPolicy(data: Data("nonsense".utf8)) == nil)
        #expect(InternetAccessPolicy(data: Data(count: InternetAccessPolicy.maxBytes + 1)) == nil)
    }

    @Test func entriesAreCappedAndOnesWithoutAHostOrPurposeAreDropped() throws {
        let many = (0..<400).map { "{\"Host\":\"h\($0).example\",\"Purpose\":\"p\"}" }.joined(separator: ",")
        let p = try #require(InternetAccessPolicy(data: Data("{\"ApplicationDescription\":\"a\",\"Connections\":[\(many),{\"Purpose\":\"no host\"},{\"Host\":\"x.example\"}]}".utf8)))
        #expect(p.connections.count == InternetAccessPolicy.maxConnections)
    }
}
