import CoreGraphics
import Testing
@testable import ENGFCore

@Suite struct GraphLabelsTests {
    @Test func shortensLongNames() {
        #expect(GraphLabels.truncated("a.example.com") == "a.example.com")
        #expect(GraphLabels.truncated(String(repeating: "a", count: 40)) == String(repeating: "a", count: 24) + "…")
    }
}
