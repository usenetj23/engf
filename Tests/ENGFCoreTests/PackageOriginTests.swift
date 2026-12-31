import Foundation
import SQLite3
import Testing
@testable import ENGFCore

@Suite("Package origin") struct PackageOriginTests {
    @Test func findsTheKegOfAProgram() throws {
        let keg = try #require(PackageOrigin.Keg(path: "/opt/homebrew/Cellar/jq/1.8.2/bin/jq"))
        #expect(keg == PackageOrigin.Keg(cellar: "/opt/homebrew/Cellar/", name: "jq", version: "1.8.2", inner: "bin/jq"))
        #expect(PackageOrigin.Keg(path: "/opt/homebrew/bin/jq") == nil)
        #expect(PackageOrigin.Keg(path: "/opt/homebrew/Cellar/jq/../../../bin/jq") == nil)
    }

    @Test func namesTheVersionsRulesWereMadeFor() {
        let rules = ["/opt/homebrew/Cellar/python@3.15/3.15.2/bin/python3.15", "/usr/bin/python3", "/opt/homebrew/Cellar/python@3.15/3.15.2/bin/pip3",
                     "bad\u{0}path", "/opt/homebrew/Cellar/python@3.15/3.15.10/bin/python3.15"]
        #expect(PackageOrigin.earlierVersions(of: "/opt/homebrew/Cellar/python@3.15/3.15.3/bin/python3.15", among: rules) == ["3.15.10", "3.15.2"])
        #expect(PackageOrigin.earlierVersions(of: "/usr/bin/python3", among: rules).isEmpty)
    }

    @Test func readsReceiptAndFormulaOfAKeg() throws {
        let cellar = FileManager.default.temporaryDirectory.appendingPathComponent("cellar-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: cellar) }
        let folder = cellar.appendingPathComponent("jq/1.8.2")
        try FileManager.default.createDirectory(at: folder.appendingPathComponent(".brew"), withIntermediateDirectories: true)
        try Data(#"{"installed_on_request":true,"time":1785483181,"source":{"tap":"homebrew/core"}}"#.utf8)
            .write(to: folder.appendingPathComponent("INSTALL_RECEIPT.json"))
        try Data("class Jq < Formula\n  desc \"Lightweight and flexible command-line JSON processor\"\n  homepage \"https://jqlang.github.io/jq/\"\nend\n".utf8)
            .write(to: folder.appendingPathComponent(".brew/jq.rb"))
        let origin = PackageOrigin.homebrew(.init(cellar: cellar.path + "/", name: "jq", version: "1.8.2", inner: "bin/jq"))
        #expect(origin.title == "jq 1.8.2, in Homebrew's folder")
        #expect(origin.summary == "Lightweight and flexible command-line JSON processor")
        #expect(origin.homepage == URL(string: "https://jqlang.github.io/jq/"))
        #expect(origin.tap == "homebrew/core" && origin.installedAt == Date(timeIntervalSince1970: 1_785_483_181))
    }

    @Test func aKegWithoutItsFilesStillNamesThePackage() {
        let origin = PackageOrigin.homebrew(.init(cellar: "/nonexistent/", name: "jq", version: "1.8.2", inner: "bin/jq"))
        #expect(origin == PackageOrigin(manager: .homebrew, name: "jq", version: "1.8.2"))
    }

    @Test func aLinkInPlaceOfAReceiptIsNotFollowed() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("keg-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: folder.appendingPathComponent("real.json"))
        try FileManager.default.createSymbolicLink(atPath: folder.appendingPathComponent("INSTALL_RECEIPT.json").path, withDestinationPath: "real.json")
        #expect(PackageOrigin.contents(folder.appendingPathComponent("real.json").path, limit: 10) == Array("{}".utf8))
        #expect(PackageOrigin.contents(folder.appendingPathComponent("INSTALL_RECEIPT.json").path, limit: 10) == nil)
        #expect(PackageOrigin.contents(folder.appendingPathComponent("real.json").path, limit: 1) == nil)
    }


    private static let schema = """
        CREATE TABLE metadata (key UNIQUE, value);
        CREATE TABLE ports (id INTEGER PRIMARY KEY, name TEXT COLLATE NOCASE, portfile TEXT, location TEXT, epoch INTEGER,
            version TEXT COLLATE VERSION, revision INTEGER, variants TEXT, requested_variants TEXT, state TEXT, date DATETIME,
            installtype TEXT, archs TEXT, requested INTEGER, os_platform TEXT, os_major INTEGER, cxx_stdlib TEXT,
            cxx_stdlib_overridden INTEGER, UNIQUE (name, epoch, version, revision, variants));
        CREATE INDEX port_name ON ports (name, epoch, version, revision, variants);
        CREATE INDEX port_state ON ports(state);
        CREATE TABLE files (id INTEGER, path TEXT, actual_path TEXT, active INTEGER, binary BOOL, FOREIGN KEY(id) REFERENCES ports(id) ON DELETE CASCADE);
        CREATE INDEX file_port ON files(id);
        CREATE INDEX file_path ON files(path);
        CREATE INDEX file_actual ON files(actual_path);
        CREATE INDEX file_actual_nocase ON files(actual_path COLLATE NOCASE);
        INSERT INTO ports (id, name, epoch, version, revision, variants, state, date, requested)
            VALUES (1, 'jq', 0, '1.8.2', 1, '', 'installed', 1785483181, 1), (3, 'odd', 0, '2.0', '1a', '', 'installed', '2024-01-01', 1), (2, 'old', 0, '1.0', 0, '', 'imaged', 1, 0);
        INSERT INTO files VALUES (1, '/opt/local/bin/jq', '/opt/local/bin/jq', 1, 1), (3, '/opt/local/bin/odd', '/opt/local/bin/odd', 1, 1), (2, '/opt/local/bin/old', '/opt/local/bin/old', 1, 1);
        """

    private func makeRegistry() throws -> URL {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("registry-\(UUID().uuidString).db")
        var database: OpaquePointer?
        #expect(sqlite3_open(file.path, &database) == SQLITE_OK)
        let open = try #require(database)
        defer { sqlite3_close(open) }
        #expect(sqlite3_create_collation_v2(open, "VERSION", SQLITE_UTF8, nil, { _, _, _, _, _ in 0 }, nil) == SQLITE_OK)
        #expect(sqlite3_exec(open, Self.schema, nil, nil, nil) == SQLITE_OK)
        return file
    }

    @Test func readsThePortOfAFileUnconfirmed() throws {
        let registry = try makeRegistry()
        defer { try? FileManager.default.removeItem(at: registry) }
        let origin = try #require(MacPortsRegistry.package(forPath: "/opt/local/bin/jq", registry: registry.path))
        #expect(origin == PackageOrigin(manager: .macPorts, name: "jq", version: "1.8.2_1", installedAt: Date(timeIntervalSince1970: 1_785_483_181)))
        let odd = MacPortsRegistry.package(forPath: "/opt/local/bin/odd", registry: registry.path)
        #expect(odd == PackageOrigin(manager: .macPorts, name: "odd", version: "2.0_0", installedAt: nil), "a text is no number")
        #expect(MacPortsRegistry.package(forPath: "/opt/local/bin/old", registry: registry.path) == nil)
        #expect(MacPortsRegistry.package(forPath: "/opt/local/bin/none", registry: registry.path) == nil)
        #expect(MacPortsRegistry.package(forPath: "/usr/local/bin/jq", registry: registry.path) == nil)
        #expect(MacPortsRegistry.package(forPath: "/opt/local/bin/jq", registry: registry.path + ".missing") == nil)
    }

    @Test func aRegistryWithViewsInPlaceOfTablesIsNotRead() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("registry-\(UUID().uuidString).db")
        defer { try? FileManager.default.removeItem(at: file) }
        var database: OpaquePointer?
        #expect(sqlite3_open(file.path, &database) == SQLITE_OK)
        let open = try #require(database)
        let schema = """
            CREATE TABLE p (id INTEGER, name TEXT, version TEXT, revision INTEGER, state TEXT, date INTEGER);
            CREATE TABLE f (id INTEGER, actual_path TEXT, active INTEGER);
            INSERT INTO p VALUES (1, 'jq', '1.8.2', 0, 'installed', 1);
            INSERT INTO f VALUES (1, '/opt/local/bin/jq', 1);
            CREATE VIEW ports AS SELECT * FROM p;
            CREATE VIEW files AS SELECT * FROM f;
            """
        #expect(sqlite3_exec(open, schema, nil, nil, nil) == SQLITE_OK)
        sqlite3_close(open)
        #expect(MacPortsRegistry.package(forPath: "/opt/local/bin/jq", registry: file.path) == nil)
    }

    @Test func everyKegOnThisMac() {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let cellar = "/opt/homebrew/Cellar/"
        var count = 0, described = 0, worst = 0.0, total = 0.0
        for name in (try? FileManager.default.contentsOfDirectory(atPath: cellar)) ?? [] {
            for version in (try? FileManager.default.contentsOfDirectory(atPath: cellar + name)) ?? [] {
                let start = ContinuousClock.now
                let origin = PackageOrigin.homebrew(.init(cellar: cellar, name: name, version: version, inner: "bin/x"))
                let elapsed = (ContinuousClock.now - start) / .milliseconds(1)
                (worst, total, count) = (max(worst, elapsed), total + elapsed, count + 1)
                if origin.summary != nil && origin.homepage != nil { described += 1 }
            }
        }
        Swift.print("PackageOrigin: \(count) kegs, \(described) with description and home page, worst \(worst) ms, total \(total) ms")
        #expect(worst < 50)
    }
}
