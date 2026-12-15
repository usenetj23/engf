import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Report collectors") struct ReportCollectorsTests {
    private let shell = URL(fileURLWithPath: "/bin/sh")

    @Test func aLongOutputKeepsItsNewestPart() throws {
        let lines = ReportExtras.logReadLimitBytes / 10
        let text = try #require(ReportCollectors.newestOutput(of: shell, arguments: ["-c", "i=0; while [ $i -lt \(lines * 3) ]; do echo \"line $i\"; i=$((i+1)); done"]))
        #expect(text.utf8.count <= ReportExtras.logReadLimitBytes * 2)
        #expect(text.hasSuffix("line \(lines * 3 - 1)\n") && !text.contains("line 0\n"))
    }

    @Test func aToolStoppedAfterItsTimeKeepsWhatItPrinted() throws {
        let text = try #require(ReportCollectors.newestOutput(of: shell, arguments: ["-c", "echo started-and-waiting; exec sleep 30"], timeout: 0.5))
        #expect(text.contains("started-and-waiting"))
    }

    @Test func aToolThatFailsSilentlyGivesNothing() {
        #expect(ReportCollectors.newestOutput(of: shell, arguments: ["-c", "exit 3"]) == nil)
    }
}
