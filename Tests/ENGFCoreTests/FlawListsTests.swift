import Foundation
import Testing
@testable import ENGFCore

enum FlawFixtures {
    static let day = Date(timeIntervalSince1970: 1_798_156_800)
    static let curl = Data(#"[{"aliases":["CVE-2014-0160"],"summary":"Old one","database_specific":{"affects":"both","severity":"High"},"affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"8.0.0"},{"fixed":"8.24.0"}]}]}]},{"aliases":["CVE-2026-125700"],"summary":"In the library","database_specific":{"affects":"lib","severity":"Low"},"affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"8.3.0"},{"fixed":"8.24.0"}]}]}]}]"#.utf8)
    static let exploited = Data(#"{"vulnerabilities":[{"cveID":"CVE-2014-0160"}]}"#.utf8)
    static let python = Data(#"{"result":{"releases":[{"name":"3.13","isEol":false,"eolFrom":"2029-10-31","latest":{"name":"3.13.18","date":"2026-12-08"}},{"name":"3.9","isEol":true,"eolFrom":"2025-10-31","latest":{"name":"3.9.25","date":"2025-10-31"}}]}}"#.utf8)

    static func lists(_ parts: [(FlawFeed, Data)] = [(.curl, curl), (.exploited, exploited), (.pythonSupport, python)]) throws -> FlawLists {
        var lists = FlawLists()
        for (feed, body) in parts { lists.record(feed, .success((try #require(try feed.kept(of: body)), .init())), at: day) }
        return lists
    }

    static let curlProgram = AppIdentity(name: "curl", path: "/opt/homebrew/Cellar/curl/8.23.0/bin/curl", signing: CodeSigning(kind: .unsigned))
}

@Suite("Versions of programs from their folders") struct ProgramVersionTests {
    @Test func readsTheFolderAndNeverApplesPrograms() throws {
        let node = AppIdentity(name: "node", path: "/Users/me/.nvm/versions/node/v24.22.3/bin/node", signing: CodeSigning(kind: .developerID))
        #expect(ProgramVersion.read(node) == ProgramVersion(product: .node, version: "24.22.3", installer: .nvm))
        #expect(ProgramVersion.read(FlawFixtures.curlProgram) == ProgramVersion(product: .curl, version: "8.23.0", installer: .homebrew, package: "curl"))
        for path in ["/usr/bin/curl", "/usr/bin/ssh", "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3.9"] {
            #expect(ProgramVersion.read(AppIdentity(name: "x", path: path, signing: CodeSigning(kind: .unsigned))) == nil, "\(path)")
        }
        #expect(ProgramVersion.read(AppIdentity(name: "x", path: "/usr/local/bin/node", signing: CodeSigning(kind: .appleSystem))) == nil)
        #expect(ProgramVersion.read(AppIdentity(name: "x", path: "/usr/local/bin/node", signing: CodeSigning(kind: .unsigned)))?.title == "Node.js (version unknown)")
    }

    @Test func readsTheVersionAFrameworkStates() throws {
        let root = FileManager.default.temporaryDirectory.appending(path: "engf-\(UUID().uuidString)").path + "/"
        defer { try? FileManager.default.removeItem(atPath: root) }
        try FileManager.default.createDirectory(atPath: root + "3.13/Resources", withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: ["CFBundleVersion": "3.13.9"], format: .xml, options: 0)
            .write(to: URL(fileURLWithPath: root + "3.13/Resources/Info.plist"))
        #expect(ProgramVersion.statedByFramework(root + "3.13/bin/python3.13", root: root) == "3.13.9")
        #expect(ProgramVersion.statedByFramework(root + "3.12/bin/python3.12", root: root) == nil)
        #expect(ProgramVersion.statedByFramework(root + "../3.13/bin/python3.13", root: root) == nil)
    }

    @Test func namesTheCommandOfEachInstaller() {
        let branch = FlawReport.Branch(name: "3.13", latest: "3.13.18", hasEnded: false)
        func command(_ installer: ProgramVersion.Installer, _ product: ProgramVersion.Product = .python, package: String? = nil) -> String? {
            ProgramVersion(product: product, version: "1", installer: installer, package: package).updateCommand(for: branch)
        }
        #expect(command(.homebrew, package: "python@3.13") == "brew upgrade python@3.13")
        #expect(command(.uv) == "uv python upgrade 3.13")
        #expect(command(.asdf, .node) == "asdf install nodejs 3.13.18")
        #expect(command(.mise) == "mise install python@3.13.18")
        #expect(command(.unknown) == nil)
    }
}

@Suite("Lists of known flaws") struct FlawListsTests {
    @Test func reportsExploitedFirstAndWhatOnlyMayApply() throws {
        let report = try #require(try FlawFixtures.lists().report(on: ProgramVersion(product: .curl, version: "8.23.0"), day: FlawFixtures.day))
        #expect(report.flaws.map(\.id) == ["CVE-2014-0160", "CVE-2026-125700"])
        #expect(report.flaws.map(\.isExploited) == [true, false] && report.flaws.map(\.mayApply) == [false, true])
        #expect(report.exploited.map(\.id) == ["CVE-2014-0160"])
        #expect(report.headline == "1 flaw used in attacks, 1 known flaw, 1 that may apply")
        #expect(try FlawFixtures.lists().report(on: ProgramVersion(product: .curl, version: "8.24.0"), day: FlawFixtures.day)?.headline == nil)
    }

    @Test func reportsSupportAndNewerVersions() throws {
        let lists = try FlawFixtures.lists()
        let old = try #require(lists.report(on: ProgramVersion(product: .python, version: "3.9.25"), day: FlawFixtures.day))
        #expect(old.branch?.hasEnded == true && !old.isBehind && !old.hasList && old.headline == "Support for 3.9 has ended")
        let behind = try #require(lists.report(on: ProgramVersion(product: .python, version: "3.13.15"), day: FlawFixtures.day))
        #expect(behind.isBehind && !behind.isWarning && behind.headline == "3.13.18 is available")
    }

    @Test func saysNothingWithoutAVersionOrLists() throws {
        #expect(try FlawFixtures.lists().report(on: ProgramVersion(product: .curl, version: nil), day: FlawFixtures.day) == nil)
        #expect(FlawLists().report(on: ProgramVersion(product: .curl, version: "8.23.0"), day: FlawFixtures.day) == nil)
        #expect(try FlawFixtures.lists().report(on: ProgramVersion(product: .openSSH, version: "10.6p1"), day: FlawFixtures.day) == FlawReport(hasList: false))
    }

    @Test func aFailureOrAnUnchangedAnswerKeepsTheList() throws {
        var lists = try FlawFixtures.lists([(.curl, FlawFixtures.curl)])
        let kept = lists[.curl]?.kept
        lists.record(.curl, .failure(URLError(.notConnectedToInternet)), at: FlawFixtures.day.addingTimeInterval(60))
        #expect(lists[.curl]?.kept == kept && lists.failures.count == 1 && lists.updatedAt == FlawFixtures.day)
        #expect(!lists.isDue(.curl, now: FlawFixtures.day.addingTimeInterval(120)) && lists.isDue(.curl, now: FlawFixtures.day.addingTimeInterval(3700)))
        lists.record(.curl, .failure(BlocklistDownload.Failure.notModified), at: FlawFixtures.day.addingTimeInterval(3700))
        #expect(lists[.curl]?.kept == kept && lists.failures.isEmpty)
        #expect(!lists.isDue(.curl, now: FlawFixtures.day.addingTimeInterval(3700 + 80_000)) && lists.isDue(.exploited, now: FlawFixtures.day))
        #expect(try JSONDecoder().decode(FlawLists.self, from: JSONEncoder().encode(lists)) == lists)
    }

    @Test func refusesWhatIsNoList() throws {
        #expect(try FlawFeed.curl.kept(of: Data("<html>".utf8)) == nil)
        #expect(try FlawFeed.exploited.kept(of: Data()) == nil)
        #expect(throws: Gunzip.Failure.notGzip) { try FlawFeed.bitnami.kept(of: Data("<html>not an archive</html>".utf8)) }
    }

    @Test func everyListComesOverHTTPSAndNamesNoProgramOfThisMac() {
        #expect(FlawFeed.allCases.allSatisfy { $0.url.scheme == "https" && $0.url.query() == nil })
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_NETWORK_TESTS"] == "1")) func readsTheRealLists() async throws {
        var lists = FlawLists()
        for feed in FlawFeed.allCases { lists.record(feed, .success(try await FlawFeed.fetch(feed, nil)), at: Date()) }
        let old = try #require(lists.report(on: ProgramVersion(product: .openSSL, version: "1.0.1f"), day: Date()))
        #expect(old.exploited.contains { $0.id == "CVE-2014-0160" } && old.branch?.hasEnded == true)
        for product in [ProgramVersion.Product.python, .node, .curl] {
            let version = product == .curl ? "8.0.0" : product == .node ? "20.0.0" : "3.12.0"
            #expect(lists.report(on: ProgramVersion(product: product, version: version), day: Date())?.flaws.isEmpty == false, "\(product)")
        }
        let validators = try #require(lists[.exploited]?.validators)
        #expect(!validators.isEmpty)
    }
}

@Suite("Servers new to a program with a flaw") struct ServerWatchTests {
    private let app = FlawFixtures.curlProgram

    @Test func asksOnlyForTheProgramAndServersItNeverUsed() {
        var configuration = RuleEngine.Configuration()
        #expect(!configuration.isNewServer(["a.example"], of: app))
        configuration.newServerWatches = [ServerWatch(path: app.path, known: ["Known.Example.", "192.0.2.1"])]
        #expect(configuration.isNewServer(["a.example"], of: app))
        #expect(!configuration.isNewServer(["known.example"], of: app) && !configuration.isNewServer(["192.0.2.1"], of: app))
        let other = AppIdentity(name: "jq", path: "/opt/homebrew/Cellar/jq/1.8/bin/jq", signing: CodeSigning(kind: .unsigned))
        #expect(!configuration.isNewServer(["a.example"], of: other))
        #expect(configuration.isNewServer(["known.example", "198.51.100.7"], of: app), "a name the resolver does not back")
        #expect(!configuration.isNewServer(["known.example", "192.0.2.1"], of: app))
        configuration.monitorOnly = true
        #expect(!configuration.isNewServer(["a.example"], of: app))
    }

    @Test func travelsWithTheConfigurationAndAnOddValueIsLeftOut() throws {
        var configuration = RuleEngine.Configuration()
        configuration.newServerWatches = [ServerWatch(path: app.path, known: ["a.example"])]
        let data = try JSONEncoder().encode(configuration)
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: data).newServerWatches == configuration.newServerWatches)
        let odd = #"{"rules":[],"groups":[],"blocklists":[],"appGroups":[],"mode":"alert","filterEnabled":true,"newServerWatches":5}"#
        #expect(try JSONDecoder().decode(RuleEngine.Configuration.self, from: Data(odd.utf8)).newServerWatches.isEmpty)
    }
}

@Suite("Servers a program was let through to") struct AllowedServersTests {
    @Test func countsOnlyWhatThisProgramWasAllowed() async throws {
        let store = try Store(location: .memory), app = FlawFixtures.curlProgram
        func entry(_ host: String, _ ip: String, _ action: RuleAction, _ direction: TrafficDirection = .outgoing, app: AppIdentity) -> LogEntry {
            LogEntry(at: FlawFixtures.day, appID: app.id, appName: app.name, action: action, host: host, ip: ip, port: 443, transport: .tcp,
                     direction: direction, interface: "wifi", country: "", reason: "", path: app.path)
        }
        let other = AppIdentity(name: "jq", path: "/opt/jq", signing: CodeSigning(kind: .unsigned))
        let newer = AppIdentity(name: "curl", path: "/opt/homebrew/Cellar/curl/8.24.0/bin/curl", signing: CodeSigning(kind: .unsigned), id: app.id)
        try await store.append(log: [entry("a.example", "192.0.2.1", .allow, app: app), entry("b.example", "192.0.2.2", .deny, app: app),
                                        entry("c.example", "192.0.2.3", .allow, .incoming, app: app), entry("d.example", "192.0.2.4", .allow, app: other), entry("e.example", "192.0.2.5", .allow, app: newer)])
        #expect(Set(try await store.allowedServers(of: app.id, path: app.path)) == ["a.example", "192.0.2.1"])
    }
}
