import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Name of a tool bundled with an application") struct BundledToolNameTests {
    @Test func namesTheToolAndItsApplication() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("engf-tool-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: root) }
        let app = root.appendingPathComponent("Host.app/Contents")
        let tool = app.appendingPathComponent("Resources/bin/python3")
        try FileManager.default.createDirectory(at: tool.deletingLastPathComponent(), withIntermediateDirectories: true)
        let info: [String: Any] = ["CFBundleIdentifier": "com.example.host.\(UUID().uuidString)", "CFBundleName": "Host"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0).write(to: app.appendingPathComponent("Info.plist"))
        try Data().write(to: tool)
        let ref = AppRef(name: "python3", bundleID: "python3", path: tool.path)
        #expect(AppDisplayName.resolve(ref) == "python3 (Host)")
    }
}
