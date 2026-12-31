import Foundation
import Testing
@testable import ENGFCore

@Suite("Local models") struct LocalModelsTests {
    static let ollama = AppIdentity(name: "ollama", path: "/opt/homebrew/Cellar/ollama/0.9.1/bin/ollama", signing: .adHoc)
    static let splash = AppIdentity(name: "Splash", bundleID: "ai.inco.splash", path: "/Applications/Example Splash.app/Contents/MacOS/Splash",
                                    signing: .developer("Example", team: "TEAM123"))
    static let python = "/opt/homebrew/Cellar/python@3.13/3.13.1/bin/python3.13"

    static func script(_ path: String?) -> AppIdentity {
        var app = AppIdentity(name: "python3.13", path: python, signing: .adHoc)
        app.script = path.map { ScriptRef(path: $0, sha256: nil) }
        return app
    }

    private func connection(_ app: AppIdentity, _ ip: String, host: String? = nil, sent: UInt64 = 0, received: UInt64 = 0, count: Int = 1,
                            action: RuleAction = .allow, interface: NetworkInterface = .wifi) -> Connection {
        Connection(app: app, endpoint: Endpoint(host: host, ip: ip, port: 443, transport: .tcp), interface: interface, state: action == .deny ? .blocked : .closed, bytesSent: sent, bytesReceived: received,
                   connectionCount: count, verdict: Verdict(action: action, source: .modeDefault(.alert), reason: "test"))
    }

    @Test func findsModelsAndWhatTheyStarted() throws {
        var curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        curl.startedByPath = Self.splash.path
        let models = LocalModels(among: [.init(Self.script(nil)), .init(curl), .init(Self.splash, isListening: true), .init(Self.ollama),
                                         .init(Self.script(nil), command: "python3.13 -m mlx_lm.server")])
        #expect(models.models.map(\.name) == ["Splash", "Ollama", "MLX LM"])
        #expect(models.models.map(\.offer) == [.program, .program, .shared] && models.models.map(\.isListening) == [true, false, false])
        #expect(models.models[0].app == Self.splash && models.models[1].id == "/opt/homebrew/Cellar/ollama/*/bin/ollama")
        #expect(models.model(ofProgram: 0) == nil && models.model(ofProgram: 9) == nil)
        let started = try #require(models.model(ofProgram: 1))
        #expect(started == (0, .started))
    }

    @Test func addsUpWhatLeftTheMac() throws {
        let v6 = "2606:4700::1111"
        let list = ConnectionList([
            connection(Self.ollama, "198.51.100.1", host: "registry.example", sent: 10, received: 100),
            connection(Self.ollama, "127.0.0.1", sent: 1_000, received: 1_000),
            connection(Self.ollama, "::ffff:127.0.0.1", sent: 1_000, received: 1_000),
            connection(Self.ollama, "192.168.1.16", sent: 1_000, received: 1_000, interface: NetworkInterface(name: "lo0", kind: .loopback)),
            connection(Self.ollama, "::ffff:192.168.1.9", sent: 7, received: 8),
            connection(Self.ollama, v6, sent: 1, received: 2),
            connection(Self.ollama, "198.51.100.2", host: "blocked.example", count: 4, action: .deny),
            connection(Self.script("/Users/me/backup.py"), "198.51.100.3", sent: 500, received: 500),
        ])
        let (programs, places) = LocalModels.programs(of: list)
        let models = LocalModels(among: programs)
        #expect(models.models.count == 1 && places.count == list.count)
        let (servers, totals) = { share in LocalModels.traffic(share, ConnectionSums(Array(share.list))) }(models.share(of: list, places: places))
        let total = try #require(totals[0])
        #expect(total.sent == 11 && total.received == 102 && total.servers == 3 && total.blocked == 4 && !total.isAtLeast)
        #expect(total.localSent == 7 && total.localReceived == 8 && total.localServers == 1 && total.startedSent == 0)
        #expect(servers[0]?.map(\.sample.endpoint.displayHost) == ["registry.example", "::ffff:192.168.1.9", v6, "blocked.example"])
        let others = LocalModels.share(ofApplications: ["nobody", Self.python], in: list)
        let theirs = LocalModels.traffic(others, ConnectionSums(Array(others.list))).totals
        #expect(theirs.count == 1 && theirs[1]?.sent == 500)
    }

    @Test func theRuleIsForEveryVersionAndNothingElse() throws {
        let group = UUID()
        func rule(_ app: AppIdentity, command: String? = nil) -> Rule? {
            LocalModels(among: [.init(app, command: command)]).models.first.flatMap { LocalModelLimit.rule(for: $0, groupID: group) }
        }
        let engine = { (rule: Rule) in
            var configuration = RuleEngine.Configuration(mode: .silentAllow)
            configuration.groups = [RuleGroup(id: group, name: "My Rules")]
            configuration.rules = [rule]
            return RuleEngine(configuration)
        }
        func action(_ engine: RuleEngine, _ app: AppIdentity, _ ip: String = "198.51.100.1", _ direction: TrafficDirection = .outgoing) -> RuleAction {
            engine.evaluate(ConnectionRequest(app: app, host: nil, ip: ip, port: 443, direction: direction)).action
        }

        let forOllama = engine(try #require(rule(Self.ollama)))
        let updated = AppIdentity(name: "ollama", path: "/opt/homebrew/Cellar/ollama/0.9.2/bin/ollama", signing: .adHoc)
        #expect(action(forOllama, Self.ollama) == .deny && action(forOllama, updated) == .deny && action(forOllama, updated, "192.168.1.9") == .deny)
        #expect(action(forOllama, Self.script(nil)) == .allow && action(forOllama, Self.ollama, "192.168.1.9", .incoming) == .allow)

        let forSplash = engine(try #require(rule(Self.splash)))
        let tool = AppIdentity(name: "python3.13", path: "/Applications/Example Splash.app/Contents/Resources/python3.13", signing: .adHoc, containerBundleID: "ai.inco.splash")
        var curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        #expect(action(forSplash, tool) == .deny && action(forSplash, curl) == .allow)
        curl.responsible = ResponsibleApp(Self.splash)
        #expect(action(forSplash, curl) == .deny)

        let forScript = engine(try #require(rule(Self.script("/Users/me/venv/bin/mlx_lm.server"))))
        #expect(action(forScript, Self.script("/Users/me/venv/bin/mlx_lm.server")) == .deny)
        #expect(action(forScript, Self.script("/Users/me/backup.py")) == .allow && action(forScript, Self.script(nil)) == .allow)
        #expect(rule(Self.script(nil), command: "python3.13 -m mlx_lm.server") == nil)
    }

    private func identity(_ ip: String, _ onLocalSubnet: Bool? = nil) -> Connection {
        Connection(app: Self.ollama, endpoint: Endpoint(host: nil, ip: ip, port: 443, transport: .tcp, geo: .local, onLocalSubnet: onLocalSubnet), interface: .wifi,
                   bytesSent: 1, bytesReceived: 1, connectionCount: 1, verdict: Verdict(action: .allow, source: .modeDefault(.alert), reason: "test"))
    }

    @Test(arguments: ["::", "0.0.0.0", "100.64.0.9", "::ffff:100.64.0.9"]) func anAddressNobodyIsSureOfIsNoLocalNetwork(_ ip: String) throws {
        func total(_ connection: Connection) throws -> LocalModels.Total {
            let list = ConnectionList([connection]), (programs, places) = LocalModels.programs(of: list)
            return try #require(LocalModels.traffic(LocalModels(among: programs).share(of: list, places: places), ConnectionSums([connection])).totals[0])
        }
        #expect(try total(identity(ip)).servers == 1)
        #expect(try total(identity(ip, true)).localServers == (ip.contains("100.64") ? 1 : 0))
    }

    @Test(arguments: ["MacOS", "Helpers"]) func aModelInsideAnotherApplicationIsHeldAlone(_ folder: String) throws {
        func inFoo(_ file: String) -> AppIdentity {
            AppIdentity(name: "Foo", bundleID: "com.example.foo", path: "/Applications/Foo.app/Contents/\(file)", helperName: file == "MacOS/Foo" ? nil : "helper",
                        signing: .developer("Example", team: "TEAM123"))
        }
        let server = inFoo("\(folder)/llama-server"), group = UUID()
        let model = try #require(LocalModels(among: [.init(server)]).models.first)
        var configuration = RuleEngine.Configuration(mode: .silentAllow)
        configuration.groups = [RuleGroup(id: group, name: "My Rules")]
        configuration.rules = [try #require(LocalModelLimit.rule(for: model, groupID: group))]
        let engine = RuleEngine(configuration)
        func action(_ app: AppIdentity) -> RuleAction { engine.evaluate(ConnectionRequest(app: app, host: nil, ip: "198.51.100.1", port: 443)).action }
        #expect(action(server) == .deny && action(inFoo("MacOS/Foo")) == .allow)
    }

    @Test func aRuleIsNotPinnedToTheProgramAsItIsNow() throws {
        var app = AppIdentity(name: "ollama", path: "/opt/example/bin/ollama", signing: .adHoc)
        app.signing.cdhash = "aa11"
        #expect(app.ref().pinnedHash == "aa11")
        let model = try #require(LocalModels(among: [.init(app)]).models.first)
        guard case .app(let ref) = try #require(LocalModelLimit.rule(for: model, groupID: UUID())).condition.app else { Issue.record("no program"); return }
        #expect(ref.pinnedHash == nil && ref.path == app.path)
    }

    @Test func theMarkIsShownTranslated() { #expect(LocalModelLimit.mark == LocalModelLimit.listedMark) }

    @Test func aToolAloneIsNoProgramForARule() throws {
        let tool = AppIdentity(name: "python3.13", path: "/Applications/Example Splash.app/Contents/Resources/python3.13", signing: .adHoc, containerBundleID: "ai.inco.splash")
        let model = try #require(LocalModels(among: [.init(tool)]).models.first)
        #expect(model.name == "Splash" && model.app == nil && LocalModelLimit.rule(for: model, groupID: UUID()) == nil)
    }

    @Test func everyProgramOneComesFromIsLookedAt() throws {
        let curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple), shell = AppIdentity(name: "sh", path: "/bin/sh", signing: .apple)
        var answered = curl, below = curl
        answered.responsible = ResponsibleApp(Self.splash)
        below.ancestors = [ResponsibleApp(shell), ResponsibleApp(Self.splash)]
        for app in [answered, below] {
            let found = LocalModels(among: [.init(Self.splash), .init(app)])
            #expect(found.models.count == 1 && found.model(ofProgram: 1)?.role == .started)
        }
    }

    @Test func readsTheMainProgramOfAnApplication() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let contents = folder.appendingPathComponent("Ollama.app/Contents"), main = contents.appendingPathComponent("MacOS/Ollama"), alone = folder.appendingPathComponent("llama-server")
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "com.electron.ollama", "CFBundleExecutable": "Ollama", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: contents.appendingPathComponent("Info.plist"))
        for file in [main, alone] { try Data("#!/bin/sh\n".utf8).write(to: file); try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: file.path) }
        var curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        curl.startedByPath = alone.path
        let tool = AppIdentity(name: "ollama", path: contents.appendingPathComponent("Resources/ollama").path, signing: .adHoc, containerBundleID: "com.electron.ollama")
        var found = LocalModels(among: [.init(tool), .init(curl)])
        #expect(found.models.map(\.app) == [nil, nil])
        found.readPrograms(AppIdentityResolver())
        #expect(found.models.compactMap { $0.app.map { URL(fileURLWithPath: $0.path).lastPathComponent } } == ["Ollama", "llama-server"])
        #expect(found.models[0].app?.containerBundleID == nil)
    }
}
