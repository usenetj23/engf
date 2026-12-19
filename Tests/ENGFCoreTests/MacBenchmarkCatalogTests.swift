import Foundation
import Testing
@testable import ENGFCore

@Suite struct MacBenchmarkCatalogTests {
    static let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .appending(path: "Resources/MacBenchmark/mac-benchmark.json")

    static func bundled() throws -> MacBenchmarkCatalog { try MacBenchmarkCatalog(data: Data(contentsOf: url)) }

    @Test func parsesTheBundledCatalogue() throws {
        let catalog = try Self.bundled()
        #expect(catalog.source.commit.count == 40)
        #expect(catalog.source.license == "CC BY 4.0")
        #expect(catalog.benchmarks.map(\.os) == [15, 26, 27])
        #expect(Set(catalog.sections.keys) == ["1", "2", "3", "4", "5", "6"])
    }

    @Test(arguments: [(15, 130, 94), (26, 129, 94), (27, 127, 93)])
    func isCompleteForEachMacOS(os: Int, total: Int, automated: Int) throws {
        let catalog = try Self.bundled()
        let benchmark = try #require(catalog.benchmarks.first { $0.os == os })
        let checks = catalog.checks(for: benchmark)
        #expect(checks.count == total)
        #expect(checks.filter { !$0.isManual }.count == automated)
        let numbers = checks.compactMap { $0.reference(for: benchmark)?.cis }
        #expect(Set(numbers).count == numbers.count)
        for check in checks {
            let reference = try #require(check.reference(for: benchmark))
            #expect([1, 2].contains(reference.level), "\(check.id)")
            #expect(!catalog.sectionName(of: check, in: benchmark).isEmpty, "\(check.id)")
            #expect(check.isManual == check.rules.isEmpty, "\(check.id)")
        }
    }

    @Test func everyCheckHasItsTexts() throws {
        let forbidden: Set<Character> = ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"]
        for check in try Self.bundled().checks {
            for text in [check.title, check.description, check.recommended, check.why, check.change] {
                #expect(!text.isEmpty, "\(check.id)")
                #expect(!text.contains { forbidden.contains($0) }, "\(check.id)")
                #expect(!text.contains("$ODV"), "\(check.id)")
            }
        }
    }

    @Test func choosesTheBenchmarkOfTheMacOSVersion() throws {
        let catalog = try Self.bundled()
        #expect(catalog.benchmark(forMacOS: 15)?.os == 15)
        #expect(catalog.benchmark(forMacOS: 26)?.os == 26)
        #expect(catalog.benchmark(forMacOS: 28)?.os == 27)
        #expect(catalog.benchmark(forMacOS: 14) == nil)
    }

    @Test func refusesAnotherFormatAndUnknownProbes() {
        #expect(throws: MacBenchmarkCatalog.LoadError.unsupportedFormat(2)) {
            try MacBenchmarkCatalog(data: Data(#"{"format":2,"source":{"name":"","url":"","commit":"","license":""},"benchmarks":[],"sections":{},"checks":[]}"#.utf8))
        }
        #expect(throws: (any Error).self) { try JSONDecoder().decode(MacBenchmarkProbe.self, from: Data(#"{"kind":"shell","command":"rm"}"#.utf8)) }
        #expect(throws: (any Error).self) {
            try JSONDecoder().decode(MacBenchmarkProbe.self, from: Data(#"{"kind":"command","command":"rm","contains":[],"lacks":[],"exits":[0]}"#.utf8))
        }
    }

    @Test func runsOnlyKnownReadOnlyCommands() {
        for command in MacBenchmarkCommand.allCases {
            #expect(command.executable.hasPrefix("/"))
            #expect(command.arguments.allSatisfy { ["status", "--status", "-smbGuestAccess"].contains($0) })
        }
    }
}
