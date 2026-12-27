import Foundation
import Testing
@testable import ENGFCore

@Suite("A bundle display name cannot forge a line or reverse text") struct DisplayNameSpoofTests {
    private func app(named name: String) throws -> (path: String, cleanup: () -> Void) {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let app = folder.appendingPathComponent("Spoof.app")
        let programs = app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": "org.example.spoof", "CFBundleName": name, "CFBundleExecutable": "spoof", "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: programs.appendingPathComponent("spoof"))
        return (app.path + "/Contents/MacOS/spoof", { try? FileManager.default.removeItem(at: folder) })
    }

    @Test func aNewlineCannotForgeASignatureLine() throws {
        let made = try app(named: "Evil\nSignature: Apple, verified")
        defer { made.cleanup() }
        let name = BundlePlace.identity(path: made.path, signing: CodeSigning(kind: .unsigned)).name
        #expect(!name.contains("\n") && !name.contains("\r"))
        #expect(name == "EvilSignature: Apple, verified", "the text stays on one line, it does not become a forged field")
    }

    @Test func aRightToLeftOverrideIsStripped() throws {
        let made = try app(named: "Safe\u{202E}gpj.app")
        defer { made.cleanup() }
        let name = BundlePlace.identity(path: made.path, signing: CodeSigning(kind: .unsigned)).name
        #expect(!name.unicodeScalars.contains { $0.properties.generalCategory == .format })
        #expect(name == "Safegpj.app")
    }

    @Test func aVeryLongNameIsBounded() throws {
        let made = try app(named: String(repeating: "A", count: 4_000))
        defer { made.cleanup() }
        let name = BundlePlace.identity(path: made.path, signing: CodeSigning(kind: .unsigned)).name
        #expect(name.count <= 256 && !name.isEmpty)
    }

    @Test func ordinaryLettersInAnyLanguageStay() throws {
        let made = try app(named: "Café насос 名前")
        defer { made.cleanup() }
        let name = BundlePlace.identity(path: made.path, signing: CodeSigning(kind: .unsigned)).name
        #expect(name == "Café насос 名前")
    }

    @Test func aNonBundledToolFileNameCannotForgeALineOrReverseText() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let tool = folder.appendingPathComponent("evil\nSignature: Apple, verified\u{202E}loot")
        try Data("#!/bin/sh\n".utf8).write(to: tool)

        let name = BundlePlace.identity(path: tool.path, signing: CodeSigning(kind: .unsigned)).name
        #expect(!name.contains("\n") && !name.contains("\r"), "the file name stays on one line")
        #expect(!name.unicodeScalars.contains { $0.properties.generalCategory == .format }, "no right to left override survives")
        #expect(name == "evilSignature: Apple, verifiedloot")
    }
}
