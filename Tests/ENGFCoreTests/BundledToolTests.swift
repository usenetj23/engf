import Foundation
import Testing
@testable import ENGFCore

@Suite("Tools inside application bundles") struct BundledToolTests {
    typealias F = Fx

    static func isTool(_ path: String, app: String = "/Applications/Xcode.app", inner: String? = nil) -> Bool {
        AppIdentityResolver.isBundledTool(URL(fileURLWithPath: path), in: URL(fileURLWithPath: app),
                                          innerBundle: URL(fileURLWithPath: inner ?? app))
    }

    @Test func onlyToolFoldersOutsideNestedBundlesCount() {
        #expect(Self.isTool("/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git-remote-http"))
        #expect(Self.isTool("/Applications/Xcode.app/Contents/Resources/bin/tool"))
        #expect(!Self.isTool("/Applications/Xcode.app/Contents/MacOS/Xcode"))
        #expect(!Self.isTool("/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app/Contents/MacOS/Simulator",
                             inner: "/Applications/Xcode.app/Contents/Developer/Applications/Simulator.app"))
    }

    private func application(main: String, _ files: [String]) throws -> (url: URL, remove: () -> Void) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("engf-tools-\(UUID().uuidString)")
        let app = folder.appendingPathComponent("Editor.app")
        for file in ["MacOS/\(main)"] + files {
            let url = app.appendingPathComponent("Contents/\(file)")
            try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try Data("x".utf8).write(to: url)
        }
        let info = ["CFBundleIdentifier": "com.example.editor", "CFBundleName": "Editor", "CFBundleExecutable": main]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        return (app, { try? FileManager.default.removeItem(at: folder) })
    }

    @Test func aGeneralToolBesideTheMainProgramIsAProgramOfItsOwn() throws {
        let (app, remove) = try application(main: "Editor", ["MacOS/git", "MacOS/python3.12", "MacOS/editor-helper", "MacOS/jre/bin/java", "Helpers/node",
                                                             "Helpers/Nested.app/Contents/MacOS/part",
                                                             "Frameworks/Python.framework/Versions/3.7/Resources/Python.app/Contents/MacOS/Python",
                                                             "PlugIns/jre.bundle/Contents/Home/bin/java"])
        defer { remove() }
        func identity(_ file: String) -> AppIdentity {
            BundlePlace.identity(path: app.path + "/Contents/" + file, signing: CodeSigning(kind: .developerID, teamID: "TEAM000001", identifier: "tool"))
        }
        for tool in ["MacOS/git", "MacOS/python3.12", "MacOS/jre/bin/java", "Helpers/node", "PlugIns/jre.bundle/Contents/Home/bin/java",
                     "Frameworks/Python.framework/Versions/3.7/Resources/Python.app/Contents/MacOS/Python"] {
            let found = identity(tool)
            #expect(found.bundleID == "tool" && found.containerBundleID == "com.example.editor" && found.helperName == nil, "\(tool)")
            #expect(BundlePlace.owner(of: app.path + "/Contents/" + tool) == nil, "\(tool)")
        }
        for part in ["MacOS/Editor", "MacOS/editor-helper", "Helpers/Nested.app/Contents/MacOS/part"] {
            #expect(identity(part).bundleID == "com.example.editor" && identity(part).containerBundleID == nil, "\(part)")
        }
        let editor = AppRef(name: "Editor", bundleID: "com.example.editor", teamID: "TEAM000001")
        #expect(F.engine([F.rule(.allow, app: .app(editor))], mode: .alert).evaluate(F.req(identity("MacOS/git"))).action == .ask)
        #expect(F.engine([F.rule(.allow, app: .app(editor))], mode: .alert).evaluate(F.req(identity("MacOS/editor-helper"))).action == .allow)
        #expect(F.engine([F.rule(.deny, app: .app(editor))], mode: .silentAllow).evaluate(F.req(identity("MacOS/git"))).action == .deny)
        var withHelpers = F.rule(.allow, app: .app(editor))
        withHelpers.coversHelpers = true
        #expect(F.engine([withHelpers], mode: .alert).evaluate(F.req(identity("MacOS/git"))).action == .allow)
    }

    @Test func theMainProgramIsNeverATool() throws {
        let (app, remove) = try application(main: "python3", ["MacOS/other"])
        defer { remove() }
        #expect(!BundlePlace(path: app.path + "/Contents/MacOS/python3").isTool)
        #expect(!BundlePlace(path: "/nonexistent/Gone.app/Contents/MacOS/git").isTool)
        #expect(!BundlePlace(path: "/Applications/Git.app/Wrapper/Git.app/Git").isTool)
    }

    static let editor = AppRef(name: "Editor", bundleID: "com.example.editor", teamID: "TEAM000001")
    static let editorsGit = AppIdentity(name: "git", bundleID: "git", path: "/Applications/Editor.app/Contents/MacOS/git",
                                        signing: CodeSigning(kind: .developerID, teamID: "TEAM000001", identifier: "git"), containerBundleID: "com.example.editor")

    private func action(_ engine: RuleEngine, _ request: ConnectionRequest) -> RuleAction {
        let swift = engine.decideInSwift(request, now: F.t0), core = engine.evaluate(request, now: F.t0)
        #expect(swift.action == core.action && swift.source == core.source)
        return core.action
    }

    @Test func whatTheApplicationsAllowAsksForHoldsForItsTools() {
        let group = AppGroup(name: "Editors", members: [Self.editor])
        for app in [AppMatcher.app(Self.editor), .group(group.id)] {
            var vpn = F.rule(.allow, app: app)
            vpn.vpn = .required
            var exit = F.rule(.allow, app: app)
            exit.exitCountry = ExitCountryRule(countries: ["CH"], whenUnknown: .block)
            let all = F.rule(.allow)
            var tunnel = F.req(Self.editorsGit)
            tunnel.interface = NetworkInterface(name: "utun4", kind: .vpn)
            for rules in [[vpn], [vpn, all]] {
                var c = F.engine(rules, mode: .silentAllow).configuration
                c.appGroups = [group]
                #expect(action(RuleEngine(c), F.req(Self.editorsGit)) == .deny)
                #expect(action(RuleEngine(c), tunnel) == .allow)
                #expect(action(RuleEngine(c), F.req(F.slack)) == .allow)
                c.rules = [exit]
                #expect(action(RuleEngine(c), F.req(Self.editorsGit)) == .deny)
                c.rules = [vpn]; c.mode = .alert
                #expect(action(RuleEngine(c), tunnel) == .ask)
                #expect(RuleEngine(c).applicableRules(for: tunnel, now: F.t0).isEmpty)
            }
        }
    }

    @Test func theRouteOfTheApplicationsAllowHoldsForItsTools() {
        var routed = F.rule(.allow, app: .app(Self.editor))
        routed.routeVia = .interface(name: "en7")
        routed.routeIfUnavailable = .block
        var c = F.engine([routed], mode: .silentAllow).configuration
        c.routingEnabled = true
        let engine = RuleEngine(c)
        #expect(RoutingTable.route(for: F.req(Self.editorsGit), in: engine, now: F.t0)?.routeRuleID == routed.id)
        #expect(RoutingTable.route(for: F.req(F.slack), in: engine, now: F.t0) == nil)
        for (app, wins) in [(AppMatcher.app(Self.editorsGit.ref()), true), (.any, false)] {
            var other = F.rule(.allow, app: app)
            other.routeVia = .interface(name: "en8")
            for (rules, isOrdered) in [([routed, other], false), ([other, routed], false), ([routed, other], true)] {
                c.rules = rules
                c.order = isOrdered ? rules.map(\.id) : nil
                #expect(RoutingTable.route(for: F.req(Self.editorsGit), in: RuleEngine(c), now: F.t0)?.routeRuleID == (wins ? other.id : routed.id))
            }
        }
    }

    @Test func aToolThatStartsAProgramCountsAsTheApplicationForDenyOnly() {
        var curl = AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple)
        curl.responsible = ResponsibleApp(Self.editorsGit)
        var helpers = F.rule(.deny, app: .app(Self.editor))
        helpers.coversHelpers = true
        #expect(action(F.engine([helpers], mode: .silentAllow), F.req(curl)) == .deny)
        for (rule, expected) in [(RuleAction.deny, RuleAction.deny), (.allow, .ask)] {
            var started = F.rule(rule)
            started.condition.via = Self.editor
            #expect(action(F.engine([started], mode: .alert), F.req(curl)) == expected)
        }
    }

    static let xcode = AppRef(name: "Xcode", bundleID: "com.apple.dt.Xcode", teamID: "59GAB85EFG")
    static let git = AppIdentity(name: "git-remote-http", bundleID: "com.apple.git-remote-http",
                                 path: "/Applications/Xcode.app/Contents/Developer/usr/libexec/git-core/git-remote-http",
                                 signing: .apple, containerBundleID: "com.apple.dt.Xcode")

    @Test func theContainersAllowDoesNotCoverTheToolButItsDenyDoes() {
        let allow = F.rule(.allow, app: .app(Self.xcode))
        #expect(F.engine([allow], mode: .alert).evaluate(F.req(Self.git)).action == .ask)
        let deny = F.rule(.deny, app: .app(Self.xcode))
        #expect(F.engine([deny], mode: .silentAllow).evaluate(F.req(Self.git)).action == .deny)
    }

    @Test func aRuleForOnePortKeepsTheProtocol() throws {
        let alert = PendingAlert(app: Self.git, endpoint: Endpoint(host: "github.com", ip: "140.82.121.3", port: 443, transport: .tcp))
        let one = try #require(AlertDecision(action: .allow, serverScope: .host, notes: " git ").makeRule(for: alert, groupID: F.group.id))
        #expect(one.condition.transport == .tcp && one.condition.server == .host("github.com") && one.notes == "git")
        let any = try #require(AlertDecision(action: .allow, portScope: .any).makeRule(for: alert, groupID: F.group.id))
        #expect(any.condition.transport == .any)
    }
}
