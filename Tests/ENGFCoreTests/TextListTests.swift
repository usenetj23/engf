import Foundation
import Testing
@testable import ENGFCore

@Suite("Text list") struct TextListTests {
    @Test("gives back every text with its kind")
    func texts() {
        let long = String(repeating: "ż", count: 400)
        let list = TextList(["a.example", "", long], text: \.self, kind: { UInt8($0.count % 7) })
        #expect(list.count == 3)
        #expect(list[0]?.text == "a.example" && list[0]?.kind == 2)
        #expect(list[1]?.text == "" && list[2]?.text == long)
        #expect(list[3] == nil && list[-1] == nil)
    }

    @Test("finds what looking at each text finds")
    func search() {
        let texts = (0..<5_000).map { "host\($0 * 7_919 % 4_999).zone\($0 % 11).example" }
        let list = TextList(texts, text: \.self)
        for needle in ["", "host1", "zone7.", "9.zone", "nothing"] {
            let expected = texts.indices.filter { needle.isEmpty || texts[$0].contains(needle) }.map(UInt32.init)
            #expect(list.select(needle) == expected, "\(needle)")
        }
    }

    @Test func times() async throws {
        guard let path = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DB"] else { return }
        let entries = try await Store(location: .file(URL(fileURLWithPath: path))).loadSnapshot().blocklists.flatMap(\.entries)
        func time<T>(_ name: String, _ work: () -> T) -> T {
            let start = ContinuousClock.now, result = work()
            print(String(format: "TEXTS %@ %.1f ms", name, (ContinuousClock.now - start) / .milliseconds(1)))
            return result
        }
        let list = time("fill \(entries.count)") { TextList(entries, text: \.value) }
        for needle in ["a", "google", "zzqq"] {
            let found = time("rust \(needle)") { list.select(needle) }
            #expect(found.count == time("swift \(needle)") { entries.filter { $0.value.contains(needle) } }.count)
        }
    }
}
