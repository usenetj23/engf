import AppKit
import Testing
@testable import ENGFUI

@MainActor
@Suite("Column fit")
struct ColumnFitTests {
    @Test("a column is as wide as its longest text, never narrower than its title")
    func width() {
        let short = ColumnFit.width(texts: ["a"], title: "Network Owner", extra: 0)
        let long = ColumnFit.width(texts: ["a", String(repeating: "wide ", count: 20)], title: "Network Owner", extra: 0)
        let padded = ColumnFit.width(texts: ["a", String(repeating: "wide ", count: 20)], title: "Network Owner", extra: 30)

        #expect(short > 80)
        #expect(long > short)
        #expect(padded == long + 30)
    }
}
