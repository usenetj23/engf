import Foundation
import Testing
@testable import ENGFCore

struct ImpostorTests {
    private static let bundleID = "io.github.usenetj23.engf.app"

    @Test func aFakeBundleWithTheSameIdentifierDoesNotMatchTheRule() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let contents = root.appendingPathComponent("eNGF.app/Contents")
        let program = contents.appendingPathComponent("MacOS/eNGF")
        try FileManager.default.createDirectory(at: program.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.copyItem(atPath: "/usr/bin/true", toPath: program.path)
        let plist = ["CFBundleIdentifier": Self.bundleID, "CFBundleExecutable": "eNGF", "CFBundleName": "eNGF"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
            .write(to: contents.appendingPathComponent("Info.plist"))

        let sign = Process()
        sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--identifier", Self.bundleID, root.appendingPathComponent("eNGF.app").path]
        sign.standardError = Pipe()
        try sign.run()
        sign.waitUntilExit()
        #expect(sign.terminationStatus == 0)

        let fake = AppIdentityResolver().identity(executablePath: program.path)
        #expect(fake.bundleID == Self.bundleID)
        #expect(!fake.signing.isVerified)
        let real = AppRef(name: "eNGF", bundleID: Self.bundleID, teamID: "2A2899WYBX", identifyBy: .signature)
        #expect(!real.matches(fake))
        let anyVersion = AppRef(name: "eNGF", teamID: "2A2899WYBX", path: "/Applications/*/eNGF", identifyBy: .path)
        #expect(!anyVersion.matches(fake))
    }
}
