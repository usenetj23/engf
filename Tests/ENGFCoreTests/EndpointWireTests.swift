import Foundation
import Testing
@testable import ENGFCore

struct EndpointWireTests {
    @Test func aProgramComesBackAsItWas() {
        for path in ["/opt/cafe\u{301}", "/opt/caf\u{e9}", "/" + String(repeating: "a", count: 3000)] {
            let table = CaptureProcessTable(), program = CaptureResponsible(path: path, teamID: "T", runsAsRoot: true)
            table.executed(pid: 5, version: 1, as: program, at: 1)
            let found = table.lookup(pid: 5, version: 1, at: 1)
            #expect(found == program && found.map { Array($0.path.utf8) } == Array(path.utf8))

            let tree = ProcessTree(), key = ProcessKey(pid: 9, seconds: -3, microseconds: 999_999)
            let first = StartedProgram(path: path, signingID: "", teamID: nil, isPlatformBinary: true, codeHash: "aa")
            _ = tree.executed(key, first)
            let news = tree.executed(key, StartedProgram(path: "/other"))
            #expect(news.origins == [.init(process: key, programs: [first])])
            let book = ProcessBook()
            book.apply(news)
            #expect(book.programs(before: key, check: \.unchecked).map { Array($0.path.utf8) } == [Array(path.utf8)])
        }
    }

    @Test func pathsMatchHoweverALetterIsComposed() {
        let one = "/Users/caf\u{e9}", two = "/Users/cafe\u{301}"
        let secrets = SecretPlaces(homes: [two], children: { _ in [] }), files = ProtectedPlaces(homes: [two])
        for home in [one, two] {
            #expect(secrets.store(at: home + "/.ssh/id_rsa", takesFolder: false)?.title == "SSH keys")
            #expect(files.touched(.write, [home + "/Library/Application Support/eNGF/a"], isExact: true)?.place == .data)
            #expect(CaptureAccessRule(path: home, allow: true).matches(CaptureProcess(path: two)))
        }
        #expect(secrets.prefixes.contains { Array($0.utf8) == Array((two + "/.ssh/").utf8) })
    }

    @Test func theListOfPlacesComesOverWhole() {
        let places = SecretPlaces(homes: ["/Users/ann", "/Users/bob"]) { $0.hasSuffix("Google/Chrome") ? (0..<60).map { "Profile \($0)" } : [] }
        #expect(places.prefixes.count > 2 * 62 * 4 && places.prefixes.allSatisfy { $0.hasPrefix("/Users/") })
        #expect(places == SecretPlaces(homes: ["/Users/bob", "/Users/ann"]) { $0.hasSuffix("Google/Chrome") ? (0..<60).map { "Profile \($0)" } : [] })
        #expect(places != SecretPlaces(homes: ["/Users/ann"], children: { _ in [] }))
    }

    @Test func anEndedBlockIsNoValue() {
        var reader = WireReader([2, 0, 0, 0, 1, 0, 0, 0, 65])
        #expect(reader.list { $0.text() } == nil && WireReader.texts([9]).isEmpty)
        var short = WireReader([1, 2, 3])
        #expect(short.number(UInt32.self) == nil && short.number(Int16.self) == 513)
    }
}
