import AppKit
import Foundation
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Mac Benchmark") struct MacBenchmarkSectionTests {
    static func catalog() throws -> MacBenchmarkCatalog {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("../../Resources/MacBenchmark/mac-benchmark.json").standardized
        return try MacBenchmarkCatalog(data: Data(contentsOf: url))
    }

    static func fixtureReport() throws -> MacBenchmarkReport {
        let catalog = try catalog()
        let benchmark = try #require(catalog.benchmark(forMacOS: 27))
        let checks = catalog.checks(for: benchmark)
        var results: [String: MacBenchmarkResult] = [:]
        for (index, check) in checks.enumerated() {
            let state: MacBenchmarkState = check.isManual ? .manual
                : check.probes.contains(where: { if case .admin = $0 { true } else { false } }) ? .needsAdmin
                : check.hardware == .intel ? .notApplicable
                : index % 4 == 0 ? .fail : index % 13 == 0 ? .notReadable : .pass
            results[check.id] = MacBenchmarkResult(checkID: check.id, state: state, observed: state == .fail ? "Off" : nil)
        }
        return MacBenchmarkReport(benchmark: benchmark, checks: checks, results: results, checkedAt: Date(timeIntervalSince1970: 1_800_000_000),
                                  sectionNames: catalog.sections)
    }

    @Test func everyPaneOfTheCatalogueOpensSystemSettings() throws {
        let panes = Set(try Self.catalog().checks.compactMap(\.pane))
        #expect(!panes.isEmpty)
        #expect(panes.filter { SystemSettingsPane(benchmarkPane: $0) == nil } == [])
    }

    @Test func rowsFollowTheSectionsAndFilters() throws {
        let report = try Self.fixtureReport()
        let all = MacBenchmarkSection.rows(report, level: .all, state: .all)
        #expect(all.map(\.id) == ["section-1", "section-2", "section-3", "section-4", "section-5", "section-6"])
        #expect(all.flatMap(\.children).count == report.checks.count)
        #expect(all.first?.title == "1 Software Updates")
        let levelTwo = MacBenchmarkSection.rows(report, level: .two, state: .all).flatMap(\.children)
        #expect(!levelTwo.isEmpty && levelTwo.allSatisfy { $0.level == "2" })
        let failed = MacBenchmarkSection.rows(report, level: .all, state: .failed).flatMap(\.children)
        #expect(!failed.isEmpty && failed.allSatisfy { $0.state == .fail })
        let unread = MacBenchmarkSection.rows(report, level: .all, state: .unreadable).flatMap(\.children)
        #expect(unread.allSatisfy { $0.state == .needsAdmin || $0.state == .notReadable })
    }

    @Test func scoreTextCountsWhatWasNotRead() {
        #expect(MacBenchmarkSection.scoreDetail(MacBenchmarkScore(states: [.pass, .fail, .needsAdmin])) == "1 of 2 passed, 1 not read")
        #expect(MacBenchmarkSection.scoreDetail(MacBenchmarkScore(states: [.pass])) == "1 of 1 passed")
    }

    @Test func runsNothingWithoutAReader() {
        let m = T.model()
        #expect(m.checkMacBenchmark() == nil)
        #expect(m.macBenchmark == nil && m.macBenchmarkRunning == false)
    }

    @Test func runsTheReaderOffTheMainActor() async throws {
        let m = T.model()
        let report = try Self.fixtureReport()
        m.macBenchmarkReader = { report }
        await m.checkMacBenchmark()?.value
        #expect(m.macBenchmark?.checks.count == report.checks.count)
        #expect(m.macBenchmarkRunning == false)
    }

    @Test func thisMacLeadsToTheBenchmark() {
        #expect(AlertsScreen.Section.allCases.map(\.title).contains("Mac Benchmark"))
    }

    @Test func textsUseNoForbiddenCharacters() throws {
        let folder = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("../../Sources/ENGFUI/Screens/Alerts")
        var lines: [String] = []
        for name in ["MacBenchmarkSection.swift", "MacBenchmarkInspector.swift"] {
            let source = try String(contentsOf: folder.appendingPathComponent(name).standardized, encoding: .utf8)
            lines += source.split(separator: "\n").filter { $0.contains("\"") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }.map(String.init)
        }
        lines += MacBenchmarkState.allCases.map(\.title) + MacBenchmarkLevel.allCases.map(\.title)
        let forbidden = "\u{2013}\u{2014}\u{00B7}\u{2022}"
        #expect(lines.filter { $0.contains(where: forbidden.contains) } == [])
    }

    @Test func renderTab() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        try FileManager.default.createDirectory(at: out, withIntermediateDirectories: true)
        SnapshotTests.forgetColumnLayouts()
        let empty = T.model()
        let filled = T.model()
        let report = try Self.fixtureReport()
        filled.showMacBenchmark(report)
        let check = try #require(report.checks.first { $0.id == "firewall" } ?? report.checks.first)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(MacBenchmarkSection(selection: .constant(nil)) {}.environment(empty),
                                     size: CGSize(width: 900, height: 500), appearance: scheme,
                                     to: out.appendingPathComponent("mac-benchmark-empty-\(name).png"))
            try SnapshotTests.render(HStack(spacing: 0) {
                MacBenchmarkSection(selection: .constant(check.id)) {}
                MacBenchmarkInspector(report: report, check: check).frame(width: 380)
            }.environment(filled), size: CGSize(width: 1280, height: 800), appearance: scheme,
                                     to: out.appendingPathComponent("mac-benchmark-filled-\(name).png"))
        }
    }
}
