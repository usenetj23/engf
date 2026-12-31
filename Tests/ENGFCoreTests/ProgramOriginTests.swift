import Darwin
import Foundation
import Testing
@testable import ENGFCore

@Suite("Program origin") struct ProgramOriginTests {
    @Test func readsTheDownloadingProgramAndDay() throws {
        let origin = try #require(DownloadOrigin.parse(Array("0083;6762f1a0;Safari;0D3C7A4E-1C9B-4F4A-9E2B-1D0F3C2A9B11".utf8)))
        #expect(origin.agent == "Safari")
        #expect(origin.date == Date(timeIntervalSince1970: 0x6762_f1a0))
        #expect(origin.text.hasPrefix("With Safari, "))
    }

    @Test func aBrokenAttributeIsNoOrigin() {
        #expect(DownloadOrigin.parse(Array("not;an;attribute".utf8)) == nil)
        #expect(DownloadOrigin.parse([]) == nil)
        #expect(DownloadOrigin.parse(Array("0081;0;;".utf8)) == DownloadOrigin(agent: nil, date: nil))
    }

    @Test func readsTheAttributeOfAFile() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("origin-\(UUID().uuidString)")
        try Data("x".utf8).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        #expect(DownloadOrigin.read(path: file.path) == nil)
        let value = Array("0083;6762f1a0;Firefox;id".utf8)
        #expect(setxattr(file.path, DownloadOrigin.attribute, value, value.count, 0, 0) == 0)
        #expect(DownloadOrigin.read(path: file.path)?.agent == "Firefox")
    }

    private func check(_ path: String, _ signing: CodeSigning, running: Bool = false) -> Notarization {
        Notarization.check(path: path, signing: signing, validatesExecutable: !running).notarization
    }

    private let someone = CodeSigning.developer("Someone", team: "ABCDE12345")

    @Test func onlyADeveloperIDProgramCanBeNotarized() {
        #expect(check("/usr/bin/true", .apple) == .apple)
        #expect(check("/tmp/tool", .adHoc) == .notNotarized)
        #expect(check("/tmp/tool", CodeSigning(kind: .unsigned)) == .notNotarized)
        var development = someone
        development.isDevelopment = true
        #expect(check("/tmp/tool", development) == .notNotarized)
    }

    @Test func aMissingTicketIsNotConfirmedNeverNotNotarized() {
        #expect(check("/usr/bin/true", someone) == .notConfirmed)
        #expect(check("/usr/bin/true", someone, running: true) == .notConfirmed)
        #expect(check("/no/such/file", someone) == .notConfirmed)
    }

    @Test func otherCodeAtThePathIsNotConfirmedAndNotKept() throws {
        var claimed = someone
        claimed.cdhash = String(repeating: "0", count: 40)
        let other = Notarization.check(path: "/usr/bin/true", signing: claimed, validatesExecutable: false)
        #expect(other == Notarization.Check(notarization: .notConfirmed, matchesSigning: false))
        let real: String = try #require(AppIdentityResolver(capacity: 16).identity(executablePath: "/usr/bin/true").signing.cdhash)
        claimed.cdhash = real
        #expect(Notarization.check(path: "/usr/bin/true", signing: claimed, validatesExecutable: false).matchesSigning)
    }

    @Test func aHelperCountsAsDownloadedWithItsApplication() {
        #expect(ProgramOrigin.outermostBundle(of: "/Applications/A.app/Contents/Frameworks/B.app/Contents/MacOS/B") == "/Applications/A.app")
        #expect(ProgramOrigin.outermostBundle(of: "/opt/homebrew/bin/jq") == nil)
    }

    @Test func isReadOncePerProgram() async throws {
        let app = AppIdentity(name: "true", path: "/usr/bin/true", signing: .apple)
        let first = try #require(await ProgramOrigin.cached(app, isRunning: false))
        async let again = ProgramOrigin.cached(app, isRunning: false)
        async let alongside = ProgramOrigin.cached(app, isRunning: false)
        #expect(first.notarization == .apple)
        #expect(await again == first)
        #expect(await alongside == first)
        #expect(ProgramOrigin.read(AppIdentity(name: "pid 1", path: "", signing: CodeSigning(kind: .unsigned)), isRunning: false) == nil)
    }

    @Test func aChangedByteIsNotNotarized() throws {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let resolver = AppIdentityResolver(capacity: 1024)
        let candidates = ((try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? []).filter { $0.hasSuffix(".app") }
        let notarized = candidates.compactMap { name -> (URL, AppIdentity, Int)? in
            let bundle = URL(fileURLWithPath: "/Applications/\(name)")
            guard let executable = Bundle(url: bundle)?.executablePath else { return nil }
            let app = resolver.identity(executablePath: executable)
            guard check(executable, app.signing) == .notarized,
                  let size = try? FileManager.default.attributesOfItem(atPath: bundle.path)[.size] as? Int else { return nil }
            return (bundle, app, size)
        }
        let (bundle, app, _) = try #require(notarized.min { $0.2 < $1.2 })
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("notarized-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: folder) }
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let copy = folder.appendingPathComponent(bundle.lastPathComponent)
        try FileManager.default.copyItem(at: bundle, to: copy)
        let executable = try #require(Bundle(url: copy)?.executablePath)
        #expect(check(executable, app.signing) == .notarized)
        let middle = (CodeSignature.slices(of: executable).running ?? 0) + 0x8000
        let file = try FileHandle(forUpdating: URL(fileURLWithPath: executable))
        try file.seek(toOffset: middle)
        let byte = try #require(try file.read(upToCount: 1)?.first)
        try file.seek(toOffset: middle)
        try file.write(contentsOf: [byte ^ 0xFF])
        try file.close()
        #expect(check(executable, app.signing) == .notConfirmed)
        #expect(check(executable, app.signing, running: true) == .notarized)
    }

    @Test func aChangedResourceIsNotNotarized() throws {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let (bundle, app) = try #require(smallestNotarizedApplication())
        let (folder, copy) = try copied(bundle)
        defer { try? FileManager.default.removeItem(at: folder) }
        let executable = try #require(Bundle(url: copy)?.executablePath)
        #expect(check(executable, app.signing) == .notarized)
        let plist = copy.appendingPathComponent("Contents/Info.plist").path
        let resources = copy.appendingPathComponent("Contents/Resources")
        let files = (FileManager.default.enumerator(atPath: resources.path)?.allObjects as? [String]) ?? []
        let resource = try #require(files.map { resources.appendingPathComponent($0).path }.first { path in
            var isFolder: ObjCBool = false
            return FileManager.default.fileExists(atPath: path, isDirectory: &isFolder) && !isFolder.boolValue && path != plist
        })
        let file = try FileHandle(forWritingTo: URL(fileURLWithPath: resource))
        try file.seekToEnd()
        try file.write(contentsOf: [0x0A])
        try file.close()
        #expect(check(executable, app.signing) == .notConfirmed)
        #expect(check(executable, app.signing, running: true) == .notarized)
    }

    @Test func aProgramWithoutACodeHashIsReadAgainWhenItsFileChanges() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("origin-\(UUID().uuidString)")
        try Data("a".utf8).write(to: file)
        defer { try? FileManager.default.removeItem(at: file) }
        let app = AppIdentity(name: "tool", path: file.path, signing: someone)
        let before = ProgramOrigin.cacheKey(app, isRunning: false)
        #expect(before == ProgramOrigin.cacheKey(app, isRunning: false))
        try Data("ab".utf8).write(to: file)
        #expect(ProgramOrigin.cacheKey(app, isRunning: false) != before)
        var hashed = app
        hashed.signing.cdhash = String(repeating: "0", count: 40)
        #expect(ProgramOrigin.cacheKey(hashed, isRunning: false) == "\(file.path)|\(String(repeating: "0", count: 40))|false")
    }

    private func smallestNotarizedApplication() -> (URL, AppIdentity)? {
        let resolver = AppIdentityResolver(capacity: 1024)
        let candidates = ((try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? []).filter { $0.hasSuffix(".app") }
        let notarized = candidates.compactMap { name -> (URL, AppIdentity, Int)? in
            let bundle = URL(fileURLWithPath: "/Applications/\(name)")
            guard let executable = Bundle(url: bundle)?.executablePath else { return nil }
            let app = resolver.identity(executablePath: executable)
            guard check(executable, app.signing) == .notarized, let size = try? FileManager.default.attributesOfItem(atPath: executable)[.size] as? Int else { return nil }
            return (bundle, app, size)
        }
        return notarized.min { $0.2 < $1.2 }.map { ($0.0, $0.1) }
    }

    private func copied(_ bundle: URL) throws -> (folder: URL, copy: URL) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("notarized-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let copy = folder.appendingPathComponent(bundle.lastPathComponent)
        try FileManager.default.copyItem(at: bundle, to: copy)
        return (folder, copy)
    }

    @Test func costPerApplicationOnThisMac() {
        guard ProcessInfo.processInfo.environment["ENGF_LIVE_MAC_READ"] == "1" else { return }
        let resolver = AppIdentityResolver(capacity: 1024)
        let names = (try? FileManager.default.contentsOfDirectory(atPath: "/Applications")) ?? []
        var worst = 0.0, total = 0.0, counts: [Notarization: Int] = [:], downloaded = 0
        for name in names where name.hasSuffix(".app") {
            guard let executable = Bundle(path: "/Applications/\(name)")?.executablePath else { continue }
            let app = resolver.identity(executablePath: executable)
            let start = ContinuousClock.now
            let origin = ProgramOrigin.read(app, isRunning: true)
            let elapsed = (ContinuousClock.now - start) / .milliseconds(1)
            (worst, total) = (max(worst, elapsed), total + elapsed)
            if let origin { counts[origin.notarization, default: 0] += 1; downloaded += origin.download == nil ? 0 : 1 }
        }
        Swift.print("ProgramOrigin: worst \(worst) ms, total \(total) ms, \(counts), \(downloaded) downloaded")
        #expect(worst < 50)
    }
}
