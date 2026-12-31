import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite(.serialized) struct MemoryTests {
    private static var footprint: Int {
        var info = rusage_info_v4()
        _ = withUnsafeMutablePointer(to: &info) { $0.withMemoryRebound(to: rusage_info_t?.self, capacity: 1) { proc_pid_rusage(getpid(), RUSAGE_INFO_V4, $0) } }
        return Int(info.ri_phys_footprint >> 20)
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_MEMORY_TESTS"] != nil)) func aListReadManyTimes() throws {
        let entries = BlocklistEntries((0..<560_000).lazy.map { BlocklistEntry("host-\($0).tracker.example")! })
        let c = FilterConfiguration(groups: [RuleGroup(name: "G")], blocklists: [Blocklist(name: "L", source: .builtIn(version: 1), entries: entries)])
        _ = try autoreleasepool { try FilterComparison(c) }
        let before = Self.footprint
        for _ in 0..<20 { _ = try autoreleasepool { try FilterComparison(c) } }
        let after = Self.footprint
        print("MEMORY \(before) to \(after)")
        #expect(after - before < 120)
    }
}
