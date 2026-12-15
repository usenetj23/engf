import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite("What Was Blocked: narrowing for a broken page") struct BlockedNarrowingTests {
    private let safari = AppIdentity(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app", signing: CodeSigning(kind: .appleSystem))
    private let chat = AppIdentity(name: "Chat", bundleID: "com.example.chat", path: "/Applications/Chat.app", signing: CodeSigning(kind: .adHoc))

    private func denied(_ app: AppIdentity, _ host: String) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: "192.0.2.7", port: 443, transport: .tcp),
                   verdict: Verdict(action: .deny, source: .modeDefault(.silentDeny), reason: "test"))
    }

    @Test func browsersOnlyKeepsBrowsers() {
        let all = [denied(safari, "cdn.example"), denied(chat, "chat.example")]
        #expect(AppModel.narrowing(all, browsersOnly: true, matching: "").map(\.app.name) == ["Safari"])
        #expect(AppModel.narrowing(all, browsersOnly: false, matching: "").count == 2)
    }

    @Test func aWordMatchesTheSiteOrTheApplication() {
        let all = [denied(safari, "cdn.shop.example"), denied(safari, "ads.other.example"), denied(chat, "chat.example")]
        #expect(AppModel.narrowing(all, browsersOnly: false, matching: " SHOP ").map(\.endpoint.host) == ["cdn.shop.example"])
        #expect(AppModel.narrowing(all, browsersOnly: false, matching: "chat").count == 1)
    }
}
