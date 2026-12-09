import Foundation
import Testing
@testable import ENGFCore

@Suite("Hosts file highlighting") struct HostsHighlightTests {
    private func pieces(_ text: String) -> [(HostsFile.Span.Kind, String)] {
        let units = Array(text.utf16)
        return HostsFile.spans(in: text).map { span in
            (span.kind, String(decoding: units[span.location..<(span.location + span.length)], as: UTF16.self))
        }
    }

    @Test func anAddressAndItsNamesAreTold() {
        let found = pieces("127.0.0.1  localhost local.example\n")
        #expect(found.map(\.0) == [.address, .name, .name])
        #expect(found.map(\.1) == ["127.0.0.1", "localhost", "local.example"])
    }

    @Test func aCommentRunsToTheEndOfTheLine() {
        let found = pieces("10.0.0.1 a.example # office\n# whole line\n")
        #expect(found.map(\.0) == [.address, .name, .comment, .comment])
        #expect(found.map(\.1) == ["10.0.0.1", "a.example", "# office", "# whole line"])
    }

    @Test func somethingThatIsNotAnAddressOrNameIsInvalid() {
        let found = pieces("nonsense a.example\n127.0.0.1 http://x.example/\n")
        #expect(found.map(\.0) == [.invalid, .name, .address, .invalid])
    }

    @Test func positionsAreUTF16OffsetsAcrossLines() {
        let text = "# zażółć\n::1 localhost\r\nfe80::1%lo0 b.example"
        let units = Array(text.utf16)
        let spans = HostsFile.spans(in: text)
        #expect(spans.map(\.kind) == [.comment, .address, .name, .address, .name])
        for span in spans { #expect(span.location + span.length <= units.count) }
        #expect(String(decoding: units[spans[3].location..<(spans[3].location + spans[3].length)], as: UTF16.self) == "fe80::1%lo0")
    }

    @Test func emptyTextHasNoSpans() {
        #expect(HostsFile.spans(in: "").isEmpty)
        #expect(HostsFile.spans(in: "\n\n   \n").isEmpty)
    }
}
