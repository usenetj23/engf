import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Recording one application in the model")
struct AppRecordingModelTests {
    private let chat = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc))

    private func flow(_ app: AppIdentity, at time: Date) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: "chat.example", ip: "192.0.2.7", port: 443, transport: .tcp), firstSeen: time, lastSeen: time,
                   verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "Allowed"))
    }

    @Test func aRecordingEndsOnTimeAndHandsOverItsReport() {
        let model = AppModel.preview
        var now = Date(timeIntervalSince1970: 1_800_000_000)
        model.clock = { now }
        model.startRecording(chat, duration: 300)
        #expect(model.recording?.app.id == chat.id)
        #expect(!model.canRecord(chat), "one recording at a time")

        now = now.addingTimeInterval(100)
        model.handle(.opened(flow(chat, at: now)))
        model.finishRecordingIfDue(now: now)
        #expect(model.recording != nil && model.finishedRecording == nil)

        now = now.addingTimeInterval(200)
        model.finishRecordingIfDue(now: now)
        #expect(model.recording == nil)
        #expect(model.finishedRecording?.entries.map(\.address) == ["192.0.2.7"])
    }

    @Test func aConnectionMadeAgainInTheRecordingShowsItsOwnFirstSeen() {
        let model = AppModel.preview
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        var now = start
        model.clock = { now }
        model.handle(.opened(flow(chat, at: start - 180)))
        model.handle(.closed(id: flow(chat, at: start).id, at: start - 179))
        model.startRecording(chat, duration: 300)

        now = start + 167
        model.handle(.opened(flow(chat, at: now)))
        model.handle(.traffic(id: flow(chat, at: now).id, bytesSent: 100, bytesReceived: 900, at: start + 168))
        model.stopRecording()
        let entry = model.finishedRecording?.entries.first
        #expect(entry?.firstSeen == start + 167)
        #expect(entry?.lastSeen == start + 168)
    }

    @Test func stoppingEarlyAndOnlyTheOfferedTimes() {
        let model = AppModel.preview
        model.startRecording(chat, duration: 123)
        #expect(model.recording == nil, "only 5, 15 and 60 minutes")
        model.startRecording(chat, duration: 900)
        model.stopRecording()
        #expect(model.recording == nil && model.finishedRecording?.appID == chat.id)
    }

    @Test func aHiddenApplicationIsNotRecorded() {
        let model = AppModel.preview
        model.hideConnections(of: chat)
        #expect(!model.canRecord(chat))
    }
}
