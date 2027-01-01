import Foundation
import Testing
@testable import ENGFCore

private final class OddServer: URLProtocol {
    private static let lock = NSLock()
    nonisolated(unsafe) private static var asked: [URL] = []
    static var seen: [URL] { lock.withLock { asked } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}
    override func startLoading() {
        guard let url = request.url else { return }
        Self.lock.withLock { Self.asked.append(url) }
        if let target = ["/away": "https://other.test/x", "/clear": "http://odd.test/x", "/moved": "https://odd.test/small"][url.path], let to = URL(string: target) {
            let response = HTTPURLResponse(url: url, statusCode: 307, httpVersion: "HTTP/1.1", headerFields: ["Location": target])!
            var next = request
            next.url = to
            client?.urlProtocol(self, wasRedirectedTo: next, redirectResponse: response)
            client?.urlProtocol(self, didFailWithError: CocoaError(.userCancelled))
            return
        }
        client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data(repeating: 7, count: url.path == "/small" ? 100 : 200_000))
        client?.urlProtocolDidFinishLoading(self)
    }

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [OddServer.self]
        return URLSession(configuration: configuration)
    }
}

@Suite("Findings of the audit of 0.6.1", .serialized) struct AuditFixesTests {
    private func url(_ text: String) throws -> URL { try #require(URL(string: text)) }


    @Test func anAnswerLongerThanItsLimitIsNotRead() async throws {
        let session = OddServer.session()
        #expect(try await session.data(for: URLRequest(url: url("https://odd.test/small")), atMost: 100).0.count == 100)
        await #expect(throws: AnswerTooLarge.self) { try await session.data(for: URLRequest(url: url("https://odd.test/small")), atMost: 99) }
        await #expect(throws: (any Error).self) { try await NetworkDNSQueryTransport(session: session).sendDoH(Data([1]), urlString: "https://odd.test/long", timeout: 5) }
    }

    @Test func aResolverIsFollowedOnlyWithinItsHost() async throws {
        let resolver = NetworkDNSQueryTransport(session: OddServer.session())
        #expect(try await resolver.sendDoH(Data([1]), urlString: "https://odd.test/moved", timeout: 5).count == 100)
        for path in ["away", "clear"] {
            _ = try? await resolver.sendDoH(Data([1]), urlString: "https://odd.test/\(path)", timeout: 5)
        }
        #expect(!OddServer.seen.contains { $0.host() == "other.test" || $0.scheme == "http" })
    }

    @Test func aListFromOutsideDoesNotLeadToTheOwnNetwork() throws {
        for inside in ["https://192.168.1.1/list", "https://127.0.0.1/list", "https://[::1]/list", "https://[fe80::1]/list", "https://0.0.0.0/list",
                       "https://nas.local/list", "https://localhost/list"] {
            #expect(try SafeDestination.leadsInside(url(inside), from: "lists.example"), "\(inside)")
            #expect(try !SafeDestination.leadsInside(url(inside), from: "192.168.1.20"), "\(inside)")
        }
        for outside in ["https://mirror.example/list", "https://1.1.1.1/list"] {
            #expect(try !SafeDestination.leadsInside(url(outside), from: "lists.example"), "\(outside)")
        }
    }


    @Test func aServerWithoutAnAddressIsJudgedByTheRules() {
        let group = RuleGroup(name: "g")
        let app = AppIdentity(name: "client", path: "/opt/client", signing: .adHoc)
        let own = AppMatcher.app(AppRef(name: "client", path: "/opt/client", identifyBy: .path))
        func rule(_ action: RuleAction, app: AppMatcher = .any, server: ServerMatcher = .any) -> [Rule] {
            [Rule(action: action, condition: RuleCondition(app: app, server: server), groupID: group.id)]
        }
        func verdict(host: String? = nil, _ set: (inout RuleEngine.Configuration) -> Void) -> Verdict {
            var configuration = RuleEngine.Configuration(rules: [], groups: [group], mode: .silentAllow)
            set(&configuration)
            return RuleEngine(configuration).evaluate(ConnectionRequest(app: app, host: host, ip: Endpoint.unknownAddress, port: 0, interface: .wifi))
        }
        #expect(verdict { _ in }.action == .allow)
        #expect(verdict { $0.rules = rule(.deny, app: own) }.action == .deny)
        #expect(verdict { $0.rules = rule(.ask, app: own) }.action == .ask)
        #expect(verdict(host: "www.bad.example") { $0.rules = rule(.deny, server: .domain("bad.example")) }.action == .deny)
        #expect(verdict { $0.mode = .alert }.action == .ask)
        #expect(verdict { $0.mode = .silentDeny }.action == .deny)
        #expect(verdict { $0.lockdown = true }.action == .deny)
        #expect(verdict { $0.vpnKillSwitch = true }.action == .deny)
        #expect(verdict { $0.monitorOnly = true; $0.mode = .silentDeny }.action == .allow)
    }

    @Test func theModeDoesNotAskAboutAServerNobodyNames() {
        let byMode = Verdict(action: .ask, source: .modeDefault(.alert), reason: "No rule matched: Alert mode asks")
        let refused = Verdict.unnamedServer(asked: byMode)
        #expect(refused?.action == .deny)
        #expect(refused?.source == .modeDefault(.alert))
        #expect(Verdict.unnamedServer(asked: Verdict(action: .ask, source: .rule(UUID()), reason: "Ask")) == nil)
        #expect(Verdict.unnamedServer(asked: Verdict(action: .ask, source: .modeDefault(.silentAllow), reason: "")) == nil)
        #expect(Verdict.unnamedServer(asked: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "")) == nil)
        #expect(Verdict.unnamedServer(asked: Verdict(action: .deny, source: .lockdown, reason: "")) == nil)
    }

    @Test func theProfileOfAnUnknownNetworkBelongsToTheFingerprint() {
        let plain = RuleEngine.Configuration(rules: [])
        var profile = plain, network = plain, watch = plain
        profile.unknownNetworkProfile = Profile(name: "Away")
        network.profileNetwork = "Home"
        watch.newServerWatches = [ServerWatch(path: "/usr/bin/curl", known: [])]
        #expect(Set([plain, profile, network, watch].map(\.fingerprint)).count == 4)
    }


    @Test func aLinkInTheSyncFolderIsNotRead() throws {
        let folder = FileManager.default.temporaryDirectory.appending(path: "engf-peers-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let data = try RulesArchive(groups: [], rules: []).encoded()
        let real = folder.appending(path: "Mac (11111111)\(RuleSync.fileSuffix)")
        try data.write(to: real)
        try FileManager.default.createSymbolicLink(at: folder.appending(path: "Link (22222222)\(RuleSync.fileSuffix)"), withDestinationURL: real)
        #expect(RuleSync.peers(in: folder, ownID: "33333333").map(\.name) == ["Mac (11111111)"])
    }


    @Test func inTheClearOnlyOnTheOwnNetwork() throws {
        for good in ["https://hooks.example/x", "http://192.168.1.5:8080", "http://opencti.local:8080", "http://localhost:80", "http://nas/x", "http://[fd00::1]/", "HTTP://10.0.0.1"] {
            #expect(SafeDestination.allows(try url(good)), "\(good)")
        }
        for bad in ["http://hooks.example/x", "http://8.8.8.8/", "http://localhost.example/", "ftp://nas/", "file:///etc/hosts", "https:///x"] {
            #expect(!SafeDestination.allows(try url(bad)), "\(bad)")
        }
    }

    @Test func onlyTelegramItselfIsTelegram() {
        #expect(WebhookDispatcher.target(for: " https://api.telegram.org/bot1:a/sendMessage ") == .telegram)
        #expect(WebhookDispatcher.target(for: "https://API.telegram.org/bot1:a/x") == .telegram)
        #expect(WebhookDispatcher.target(for: "https://api.telegram.org.example/bot1:a/x") == .generic)
        #expect(WebhookDispatcher.target(for: "https://hooks.example/?api.telegram.org") == .generic)
        #expect(WebhookDispatcher.target(for: "http://api.telegram.org/bot1:a/x") == nil && WebhookDispatcher.target(for: "") == nil)
    }

    @Test func aRedirectedWebhookCountsAsNotDelivered() {
        let webhook = WebhookDispatcher(session: OddServer.session())
        let message = WebhookMessage(title: "t", body: "b", severity: "critical", entity: "e", occurredAt: Date(timeIntervalSince1970: 0))
        #expect(!webhook.deliver(message, to: "https://odd.test/away") && webhook.consecutiveFailures == 1)
        #expect(webhook.deliver(message, to: "https://odd.test/small") && webhook.consecutiveFailures == 0)
        #expect(!OddServer.seen.contains { $0.host() == "other.test" })
    }


    @Test func theDatabaseIsForItsUserAlone() async throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-own-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        func mode(_ name: String) throws -> Int? {
            try FileManager.default.attributesOfItem(atPath: folder.appendingPathComponent(name).path)[.posixPermissions] as? Int
        }
        let file = folder.appendingPathComponent("engf.sqlite")
        do {
            let store = try Store(location: .file(file))
            try await store.setSetting("a", "b")
            #expect(try mode("") == 0o700 && mode("engf.sqlite") == 0o600)
            for beside in ["engf.sqlite-wal", "engf.sqlite-shm"] where FileManager.default.fileExists(atPath: folder.appendingPathComponent(beside).path) {
                #expect(try mode(beside) == 0o600, "\(beside)")
            }
            try await store.copyDatabase(to: folder.appendingPathComponent("copy.sqlite"))
            #expect(try mode("copy.sqlite") == 0o600)
        }
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: file.path)
        let again = try Store(location: .file(file))
        #expect(try await again.setting("a") == "b")
        #expect(try mode("engf.sqlite") == 0o600)
    }

    @Test func aSyncFileThatGrewIsNotRead() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-grown-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: file) }
        try Data(count: 11).write(to: file)
        let listed = SyncFolderFiles.File(url: file, modified: .now)
        #expect(SyncFolderFiles.contents(of: listed, maxBytes: 11)?.count == 11 && SyncFolderFiles.contents(of: listed, maxBytes: 10) == nil)
    }


    @Test func theSwitchForUnknownCountriesReachesTheRules() throws {
        let rule = Rule(action: .deny, condition: RuleCondition(geo: .except(["PL"])), groupID: Fx.group.id)
        func action(_ isOn: Bool, _ ip: String, _ country: String?) -> RuleAction {
            var configuration = RuleEngine.Configuration(rules: [rule], groups: [Fx.group])
            configuration.countsUnknownCountries = isOn
            configuration.mode = .silentAllow
            return RuleEngine(configuration, countryLookup: { _ in country }).evaluate(Fx.req(Fx.safari, host: nil, ip: ip, port: 443), now: Fx.t0).action
        }
        #expect(action(true, "8.8.8.8", nil) == .deny && action(false, "8.8.8.8", nil) == .allow)
        #expect(action(true, "8.8.8.8", "PL") == .allow && action(true, "192.168.1.9", nil) == .allow)
    }

    @Test func aChangeOfTheVPNRouteBuildsTheEngineAnew() {
        let plain = RuleEngine.Configuration()
        var routed = plain, known = plain, counts = plain
        routed.routeViaVPN = true
        known.routeNetworks = [UUID(): []]
        counts.countsUnknownCountries = true
        #expect(Set([plain, routed, known, counts].map(\.fingerprint)).count == 4)
    }
}
