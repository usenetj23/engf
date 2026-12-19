import Foundation
import Testing
@testable import ENGFCore

@Suite("Recording one application") struct AppRecordingTests {
    private let chat = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc))
    private let other = AppIdentity(name: "Other", bundleID: "com.example.other", path: "/Applications/Other.app", signing: CodeSigning(kind: .adHoc))
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)
    private let allow = Verdict(action: .allow, source: .modeDefault(.alert), reason: "Allowed by mode")

    private func connection(_ app: AppIdentity, host: String?, ip: String, port: UInt16 = 443, sent: UInt64 = 0, received: UInt64 = 0,
                            count: Int = 1, first: Date, last: Date, live: Bool = false, country: String? = nil) -> Connection {
        let geo = country.map { GeoLocation(city: "", country: $0 == "DE" ? "Germany" : $0, countryCode: $0, latitude: 1, longitude: 1) }
        return Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: port, transport: .tcp, geo: geo), bytesSent: sent,
                          bytesReceived: received, connectionCount: count, firstSeen: first, lastSeen: last, isLive: live, verdict: allow)
    }

    @Test func reportsOnlyWhatTheApplicationAddedSinceTheStart() {
        let old = connection(chat, host: "old.example", ip: "192.0.2.1", sent: 100, received: 1_000, count: 3, first: t0 - 3_600, last: t0 - 60)
        let quiet = connection(chat, host: "quiet.example", ip: "192.0.2.3", sent: 5, received: 5, first: t0 - 3_600, last: t0 - 30)
        let recording = AppRecording(app: chat, started: t0, duration: 300, connections: [old, quiet])

        var grown = old; grown.bytesSent = 150; grown.bytesReceived = 4_000; grown.connectionCount = 4; grown.lastSeen = t0 + 120
        let fresh = connection(chat, host: "new.example", ip: "192.0.2.2", sent: 10, received: 20, first: t0 + 30, last: t0 + 60, country: "DE")
        let foreign = connection(other, host: "other.example", ip: "192.0.2.9", first: t0 + 10, last: t0 + 20)
        let report = recording.report(connections: [grown, quiet, fresh, foreign], ended: t0 + 300)

        #expect(report.entries.count == 2, "the quiet connection and the other application are not in it")
        let first = report.entries[0]
        #expect(first.host == "old.example" && first.bytesSent == 50 && first.bytesReceived == 3_000 && first.connections == 1)
        #expect(first.firstSeen == t0, "a connection older than the recording starts at the recording")
        let second = report.entries[1]
        #expect(second.host == "new.example" && second.countryCode == "DE" && second.connections == 1 && second.verdict == "Allow")
        #expect(report.bytesSent == 60 && report.hosts == ["old.example", "new.example"] && report.countries == ["DE"])
    }

    @Test func firstSeenIsWhenTheConnectionFirstDidSomethingInTheRecording() {
        let earlier = connection(chat, host: "www.example.org", ip: "192.0.2.1", sent: 80, received: 900, first: t0 - 600, last: t0 - 590)
        let open = connection(chat, host: "stream.example", ip: "192.0.2.4", sent: 10, received: 10, first: t0 - 60, last: t0 - 1, live: true)
        let recording = AppRecording(app: chat, started: t0, duration: 300, connections: [earlier, open])

        var again = earlier; again.bytesSent = 160; again.connectionCount = 2; again.lastSeen = t0 + 168
        var moved = open; moved.bytesReceived = 500; moved.lastSeen = t0 + 100
        let fresh = connection(chat, host: "new.example", ip: "192.0.2.2", sent: 10, first: t0 + 30, last: t0 + 60)
        var activity: [String: Date] = [:]
        for (id, at) in [(again.id, t0 + 167), (again.id, t0 + 168), (moved.id, t0 + 100), (fresh.id, t0 + 30), (again.id, t0 + 900)] {
            activity[id] = recording.firstActivity(activity[id], at: at)
        }
        #expect(activity[again.id] == t0 + 167, "the earliest event in the recording, none after its end")

        let entries = recording.report(connections: [again, moved, fresh], ended: t0 + 300, activity: activity).entries
        #expect(entries.first { $0.host == "www.example.org" }?.firstSeen == t0 + 167, "its own time, not the start")
        #expect(entries.first { $0.host == "stream.example" }?.firstSeen == t0, "already open at the start: the start")
        #expect(entries.first { $0.host == "new.example" }?.firstSeen == t0 + 30)
    }

    @Test func firstSeenIsNeverBeforeTheConnectionItself() {
        let recording = AppRecording(app: chat, started: t0, duration: 300, connections: [])
        let fresh = connection(chat, host: "new.example", ip: "192.0.2.2", sent: 10, first: t0 + 30, last: t0 + 60)
        let report = recording.report(connections: [fresh], ended: t0 + 300, activity: [fresh.id: t0 + 1])
        #expect(report.entries.first?.firstSeen == t0 + 30)
        #expect(recording.firstActivity(nil, at: t0 - 1) == nil)
    }

    @Test func theRecordingEndsAfterItsTimeAndNeverReportsPastIt() {
        let recording = AppRecording(app: chat, started: t0, duration: 300, connections: [])
        #expect(!recording.isDue(at: t0 + 299) && recording.isDue(at: t0 + 300))
        #expect(recording.remaining(at: t0 + 100) == 200)
        #expect(recording.report(connections: [], ended: t0 + 9_000).ended == t0 + 300)
        #expect(AppRecording.durations == [300, 900, 3_600])
    }

    @Test func markdownAndJSONCarryTheSameFacts() throws {
        let c = connection(chat, host: "a|b.example", ip: "192.0.2.5", port: 8443, sent: 1_500, received: 2_500_000, first: t0 + 5, last: t0 + 50, country: "DE")
        let report = AppRecording(app: chat, started: t0, duration: 900, connections: []).report(connections: [c], ended: t0 + 100)
        let markdown = report.markdown()
        #expect(markdown.contains("# eNGF recording: Chat") && markdown.contains("a\\|b.example") && markdown.contains("8443"))
        #expect(markdown.contains("2.5 MB") && markdown.contains("DE") && markdown.contains("TCP"))
        for banned in ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"] { #expect(!markdown.contains(banned)) }

        let object = try #require(JSONSerialization.jsonObject(with: report.json()) as? [String: Any])
        let rows = try #require(object["connections"] as? [[String: Any]])
        #expect(rows.count == 1 && rows[0]["address"] as? String == "192.0.2.5" && rows[0]["port"] as? Int == 8443)
        #expect(rows[0]["verdict"] as? String == "Allow" && rows[0]["countryCode"] as? String == "DE")
        let summary = try #require(object["summary"] as? [String: Any])
        #expect(summary["hosts"] as? Int == 1 && summary["bytesReceived"] as? Int == 2_500_000)
    }

    @Test func anEmptyRecordingSaysSo() {
        let report = AppRecording(app: chat, started: t0, duration: 300, connections: []).report(connections: [], ended: t0 + 300)
        #expect(report.entries.isEmpty && report.markdown().contains("no connections"))
        #expect(report.suggestedName.hasPrefix("eNGF recording Chat 20"))
    }
}
