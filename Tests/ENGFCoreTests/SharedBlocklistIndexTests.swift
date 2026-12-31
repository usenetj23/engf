import Foundation
import Testing
@testable import ENGFCore

@Suite("The same entry in lists that apply differently") struct OverlappingBlocklistTests {
    private func list(_ name: String, scope: BlocklistScope) -> Blocklist {
        var list = Blocklist(name: name, source: .imported(path: "\(name).txt"), entries: [BlocklistEntry("ads.example.com")!])
        list.scope = scope
        return list
    }

    @Test func aBrowsersOnlyListDoesNotHideAListForEveryApplication() {
        let browsers = list("Browsers", scope: .browsersOnly)
        let everyone = list("Everyone", scope: .allApps)
        let request = ConnectionRequest(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .adHoc),
                                        host: "ads.example.com", ip: "203.0.113.7", port: 443)
        let engine = RuleEngine(RuleEngine.Configuration(blocklists: [browsers, everyone], mode: .silentAllow))
        #expect(engine.evaluate(request).matchedBlocklistID == everyone.id)
    }
}
