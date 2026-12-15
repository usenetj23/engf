import Foundation
import Testing
@testable import ENGFCore

@Suite("Loaded libraries") struct LoadedLibrariesTests {
    private func file(_ bytes: [UInt8]) throws -> String {
        let path = NSTemporaryDirectory() + "lib-\(UUID().uuidString)"
        try Data(bytes).write(to: URL(fileURLWithPath: path))
        return path
    }

    private func header(type: UInt32) -> [UInt8] {
        [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01, 0, 0, 0, 0] + withUnsafeBytes(of: type.littleEndian, Array.init) + [0, 0, 0, 0]
    }

    @Test func aDylibAndABundleAreLibrariesAnExecutableIsNot() throws {
        #expect(LoadedLibraries.isLibraryFile(at: try file(header(type: 6))))
        #expect(LoadedLibraries.isLibraryFile(at: try file(header(type: 8))))
        #expect(!LoadedLibraries.isLibraryFile(at: try file(header(type: 2))))
        #expect(!LoadedLibraries.isLibraryFile(at: try file([UInt8]("just text, long enough to read".utf8))))
        #expect(!LoadedLibraries.isLibraryFile(at: "/nonexistent/file"))
    }

    @Test func aUniversalFileIsJudgedByItsFirstArchitecture() throws {
        var fat: [UInt8] = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        fat += header(type: 6)
        #expect(LoadedLibraries.isLibraryFile(at: try file(fat)))
    }

    @Test func onlyLibrariesOutsideTheSystemWithoutADeveloperAreReported() {
        let files = ["/Applications/A.app/Contents/Frameworks/Good.dylib", "/Users/me/Library/Evil.dylib", "/tmp/AdHoc.dylib",
                     "/System/Library/Frameworks/X.dylib", "/usr/lib/libfoo.dylib", "/Users/me/data.txt"]
        let kinds: [String: CodeSigning.Kind] = [files[0]: .developerID, files[1]: .unsigned, files[2]: .adHoc,
                                                 files[3]: .unsigned, files[4]: .unsigned]
        let found = LoadedLibraries.unsignedLibraries(among: files, isLibrary: { $0 != files[5] }, kind: { kinds[$0] ?? .unsigned })
        #expect(found == [files[1], files[2]])
    }

    @Test func noMoreThanTheLimitIsChecked() {
        let files = (0..<(LoadedLibraries.maxChecked + 50)).map { "/Users/me/lib\($0).dylib" }
        var asked = 0
        _ = LoadedLibraries.unsignedLibraries(among: files, isLibrary: { _ in true }, kind: { _ in asked += 1; return .unsigned })
        #expect(asked == LoadedLibraries.maxChecked)
    }

    @Test func aProgramThatIsNotVerifiedIsNotExamined() {
        let adHoc = AppIdentity(name: "tool", path: "/opt/homebrew/bin/tool", signing: .adHoc)
        #expect(LoadedLibraries.unsigned(inProcess: getpid(), running: adHoc) == nil)
    }

    @Test func aProcessThatIsNotTheNamedProgramIsNotExamined() {
        let other = AppIdentity(name: "Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", signing: .apple)
        #expect(LoadedLibraries.unsigned(inProcess: getpid(), running: other) == nil)
    }

    @Test func itCanReadItsOwnProcess() {
        #expect((LoadedLibraries.mappedFiles(pid: getpid())?.count ?? 0) > 0)
        #expect(LoadedLibraries.mappedFiles(pid: 1) == nil || getuid() == 0)
    }

    @Test func aSignatureCheckIsRememberedUntilTheFileChanges() throws {
        let cache = LibrarySigningCache()
        let path = try file([1, 2, 3])
        var asked = 0
        let first = cache.kind(of: path) { asked += 1; return .adHoc }
        let again = cache.kind(of: path) { asked += 1; return .developerID }
        #expect(first == .adHoc && again == .adHoc && asked == 1)
        try Data([1, 2, 3, 4]).write(to: URL(fileURLWithPath: path))
        let changed = cache.kind(of: path) { asked += 1; return .developerID }
        #expect(changed == .developerID && asked == 2)
    }

    @Test func theCacheStaysWithinItsLimitAndFilesThatCannotBeReadAreNotRemembered() throws {
        let cache = LibrarySigningCache(limit: 3)
        for _ in 0..<10 { _ = cache.kind(of: try file([9])) { .unsigned } }
        #expect(cache.count <= 3)
        var asked = 0
        _ = cache.kind(of: "/nonexistent/lib.dylib") { asked += 1; return .unsigned }
        _ = cache.kind(of: "/nonexistent/lib.dylib") { asked += 1; return .unsigned }
        #expect(asked == 2)
    }
}
