import Foundation
import Testing
@testable import ENGFCore

@Suite("An application replaced by another at the same path") struct ReplacedApplicationTests {
    private func write(_ name: String, identifier: String, executable: String, to app: URL) throws {
        try? FileManager.default.removeItem(at: app)
        let programs = app.appendingPathComponent("Contents/MacOS")
        try FileManager.default.createDirectory(at: programs, withIntermediateDirectories: true)
        let info = ["CFBundleIdentifier": identifier, "CFBundleName": name, "CFBundleExecutable": executable, "CFBundlePackageType": "APPL"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Contents/Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: programs.appendingPathComponent(executable))
    }

    @Test func itsNameAndIdentifierAreReadAgain() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let app = folder.appendingPathComponent("Some.app"), signing = CodeSigning(kind: .unsigned)
        try write("First", identifier: "org.example.first", executable: "first", to: app)
        let first = BundlePlace.identity(path: app.path + "/Contents/MacOS/first", signing: signing)
        #expect(first.name == "First" && first.bundleID == "org.example.first" && first.helperName == nil)

        try write("Second", identifier: "org.example.second", executable: "second", to: app)
        let path = app.path + "/Contents/MacOS/second"
        let second = BundlePlace.identity(path: path, signing: signing)
        #expect(second.name == "Second")
        #expect(second.bundleID == "org.example.second")
        #expect(second.helperName == nil, "it is the application's main program")
        #expect(BundlePlace.owner(of: path)?.bundleID == "org.example.second")
        #expect(BundlePlace.owner(of: path)?.isMain == true)
    }

    @Test(arguments: ["", "<plist", String(repeating: " ", count: 2 << 20)])
    func anInfoThatCannotBeReadKeepsWhatWasKnown(content: String) throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: folder) }
        let app = folder.appendingPathComponent("Some.app"), path = app.path + "/Contents/MacOS/first", signing = CodeSigning(kind: .unsigned)
        try write("First", identifier: "org.example.first", executable: "first", to: app)
        let before = BundlePlace.identity(path: path, signing: signing)
        try Data(content.utf8).write(to: app.appendingPathComponent("Contents/Info.plist"))
        #expect(BundlePlace.identity(path: path, signing: signing) == before)
        try FileManager.default.removeItem(at: app.appendingPathComponent("Contents/Info.plist"))
        #expect(BundlePlace.identity(path: path, signing: signing) == before)
        try write("Second", identifier: "org.example.second", executable: "first", to: app)
        try Data(count: 2 << 20).write(to: app.appendingPathComponent("Contents/Info-macos.plist"))
        #expect(BundlePlace.identity(path: path, signing: signing) == before)
    }
}
