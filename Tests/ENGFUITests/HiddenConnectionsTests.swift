import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Hidden connections") struct HiddenConnectionsTests {
    private let chat = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc))
    private let mail = AppIdentity(name: "Mail", bundleID: "com.example.mail", path: "/Applications/Mail.app", signing: CodeSigning(kind: .adHoc))

    private func connection(_ app: AppIdentity, _ host: String, action: RuleAction = .allow) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                   verdict: Verdict(action: action, source: .modeDefault(.silentAllow), reason: "test"))
    }

    private func model() throws -> AppModel { AppModel(store: try Store(location: .memory)) }

    @Test func aHiddenAppsConnectionsShareOneRowWithNoDestination() throws {
        let m = try model()
        m.hideConnections(of: chat)
        m.handle(.opened(connection(chat, "a.example")))
        m.handle(.opened(connection(chat, "b.example")))
        let rows = m.flows.values.filter { $0.app.id == chat.id }
        #expect(rows.count == 1)
        #expect(rows.first?.connectionCount == 2 && rows.first?.endpoint.displayHost == "Hidden")
        #expect(rows.first.map { $0.id.contains("a.example") || $0.id.contains("b.example") } == false)
    }

    @Test func noLogEntryIsKeptButOtherAppsAreUnaffected() async throws {
        let m = try model()
        m.hideConnections(of: chat)
        m.handle(.opened(connection(chat, "a.example")))
        m.handle(.opened(connection(mail, "c.example")))
        let entries = try await m.logEntries(LogQuery(), range: nil)
        #expect(entries.map(\.appName) == ["Mail"])
        #expect(m.flows.values.contains { $0.app.id == mail.id && $0.endpoint.displayHost == "c.example" })
    }

    @Test func trafficAndClosingStayWithTheHiddenRow() throws {
        let m = try model()
        m.hideConnections(of: chat)
        let c = connection(chat, "a.example")
        m.handle(.opened(c))
        m.handle(.traffic(id: c.id, bytesSent: 10, bytesReceived: 20, at: Date()))
        m.handle(.closed(id: c.id, at: Date()))
        let row = try #require(m.flows.values.first { $0.app.id == chat.id })
        #expect(row.bytesSent == 10 && row.bytesReceived == 20 && !row.isLive)
        #expect(m.flows.count == 1)
    }

    @Test func makingRoomKeepsTheFlowsOfALiveRow() throws {
        let m = try model()
        m.hideConnections(of: chat)
        m.hideConnections(of: mail)
        var open = connection(chat, "a.example")
        open.isLive = true
        m.handle(.opened(open))
        var ended = connection(mail, "c.example")
        ended.isLive = true
        m.handle(.opened(ended))
        let mailRow = AppModel.hiddenFlowID(mail.id)
        m.flows[mailRow]?.isLive = false
        m.forgetEndedHiddenFlows()
        #expect(m.hiddenFlowIDs[open.id] != nil && m.hiddenFlowIDs[ended.id] == nil)
        m.handle(.traffic(id: open.id, bytesSent: 5, bytesReceived: 5, at: Date()))
        #expect(m.flows[AppModel.hiddenFlowID(chat.id)]?.bytesSent == 5)
    }

    @Test func theVerdictStillAppliesAndIsShown() throws {
        let m = try model()
        m.hideConnections(of: chat)
        m.handle(.opened(connection(chat, "a.example", action: .deny)))
        #expect(m.flows.values.first?.isDenied == true)
    }

    @Test func hidingRemovesTheHistoryItAlreadyHasAndShowingBringsNormalRecordingBack() async throws {
        let m = try model()
        m.handle(.opened(connection(chat, "old.example")))
        m.hideConnections(of: chat)
        #expect(!m.flows.values.contains { $0.endpoint.displayHost == "old.example" })
        m.showConnections(of: chat.id)
        m.handle(.opened(connection(chat, "new.example")))
        #expect(m.flows.values.contains { $0.endpoint.displayHost == "new.example" })
        #expect(m.settings.hiddenApps.isEmpty)
    }

    @Test func hidingTwiceKeepsOneEntry() throws {
        let m = try model()
        m.hideConnections(of: chat)
        m.hideConnections(of: chat)
        #expect(m.settings.hiddenApps == [HiddenApp(id: chat.id, name: "Chat")])
    }

    @Test func lockedSettingsRefuseToHideOrShowAndKeepTheHistory() async throws {
        let m = try model()
        m.handle(.opened(connection(chat, "old.example")))
        m.updateSettings(by: .user) { $0.settingsEditingProtected = true }
        m.lockSettings()
        m.hideConnections(of: chat)
        #expect(!m.isHidden(chat))
        #expect(m.lastError != nil)
        #expect(m.flows.values.contains { $0.app.id == chat.id && $0.endpoint.displayHost == "old.example" })
        m.unlockSettings()
        m.hideConnections(of: chat)
        #expect(m.isHidden(chat))
        m.lockSettings()
        m.showConnections(of: chat.id)
        #expect(m.isHidden(chat))
    }
}
