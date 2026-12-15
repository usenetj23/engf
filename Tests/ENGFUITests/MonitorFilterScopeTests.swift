import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Monitor filters: network, extensions, owner, and grouping by helper") @MainActor struct MonitorFilterScopeTests {
    private func connection(ip: String = "93.184.216.34", path: String = "/Applications/A.app/Contents/MacOS/A", uid: UInt32? = nil,
                            helper: String? = nil, helperID: String? = nil) -> Connection {
        var app = AppIdentity(name: "A", bundleID: "com.example.a", path: path, signing: .apple)
        app.userID = uid
        app.helperName = helper
        app.helperBundleID = helperID
        return Connection(app: app, endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp), state: .established,
                          verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
    }

    @Test func aNetworkChoiceKeepsLocalOrInternetConnections() {
        var filter = MonitorFilter()
        filter.scope = .localNetwork
        #expect(filter.accepts(connection(ip: "192.168.1.5")))
        #expect(!filter.accepts(connection()))
        filter.scope = .internet
        #expect(!filter.accepts(connection(ip: "192.168.1.5")))
        #expect(filter.accepts(connection()))
    }

    @Test func networkExtensionsCanBeHidden() {
        var filter = MonitorFilter()
        filter.hidesNetworkExtensions = true
        #expect(filter.accepts(connection()))
        #expect(!filter.accepts(connection(path: "/Applications/VPN.app/Contents/Library/SystemExtensions/com.vpn.ext.systemextension/Contents/MacOS/ext")))
        #expect(!filter.accepts(connection(path: "/Applications/VPN.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel")))
        filter.hidesNetworkExtensions = false
        #expect(filter.accepts(connection(path: "/Applications/VPN.app/Contents/PlugIns/Tunnel.appex/Contents/MacOS/Tunnel")))
    }

    @Test func theOwnerChoiceSeparatesYouTheSystemAndOtherUsers() {
        let me = getuid()
        let other: UInt32 = me == 1000 ? 1001 : 1000
        var filter = MonitorFilter()
        filter.runBy = .me
        #expect(filter.accepts(connection(uid: me)))
        #expect(!filter.accepts(connection(uid: 0)) && !filter.accepts(connection(uid: other)))
        filter.runBy = .system
        #expect(filter.accepts(connection(uid: 0)) && !filter.accepts(connection(uid: me)))
        filter.runBy = .otherUsers
        #expect(filter.accepts(connection(uid: other)))
        #expect(!filter.accepts(connection(uid: me)) && !filter.accepts(connection(uid: 0)))
        for choice in [MonitorFilter.RunBy.me, .system, .otherUsers] {
            filter.runBy = choice
            #expect(!filter.accepts(connection(uid: nil)))
        }
    }

    @Test func theNewChoicesCountAsActiveAndAreSummarised() {
        var filter = MonitorFilter()
        #expect(!filter.isActive)
        filter.scope = .internet
        #expect(filter.isActive && FilterSummary.text(filter) == "Internet")
        filter = MonitorFilter(); filter.hidesNetworkExtensions = true
        #expect(filter.isActive && FilterSummary.text(filter) == "Without Network Extensions")
        filter = MonitorFilter(); filter.runBy = .otherUsers
        #expect(filter.isActive && FilterSummary.text(filter) == "Run by Other Users")
    }

    @Test func listeningPortsAreOnlyShownWhenNoNewChoiceIsMade() {
        var filter = MonitorFilter()
        filter.state = .listen
        #expect(filter.showsListeningOnly)
        filter.scope = .localNetwork
        #expect(!filter.showsListeningOnly)
    }

    @Test func helpersFormTheirOwnGroups() {
        let chrome = connection(helper: "Chrome Helper", helperID: "com.google.Chrome.helper")
        let named = connection(helper: "Slack Helper")
        let none = connection()
        #expect(ConnectionGrouping.helperKey(chrome.app) == "com.google.Chrome.helper")
        #expect(ConnectionGrouping.helperKey(named.app) == "Slack Helper")
        #expect(ConnectionGrouping.helperKey(none.app) == "none")
        #expect(ConnectionGrouping.helperTitle(chrome.app) == "Chrome Helper")
        #expect(ConnectionGrouping.helperTitle(none.app) == "No Helper")
        #expect(ConnectionGrouping.helper.title == "Helper")
    }
}
