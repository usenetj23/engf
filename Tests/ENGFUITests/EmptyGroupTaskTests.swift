import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Tasks on empty groups") struct EmptyGroupTaskTests {
    @Test func identityCardShowsTheNotarization() async throws {
        _ = NSApplication.shared
        let app = AppIdentity(name: "true", path: "/usr/bin/true", signing: CodeSigning(kind: .appleSystem))
        let window = NSWindow(contentRect: .init(x: 0, y: 0, width: 320, height: 600), styleMask: [.borderless], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        defer { window.close() }
        let host = NSHostingView(rootView: InspectedAppIdentityCard(app: app).frame(width: 300))
        window.contentView = host
        host.layoutSubtreeIfNeeded()
        let empty = host.fittingSize.height
        for _ in 0..<600 where host.fittingSize.height < empty + 10 { try await Task.sleep(for: .milliseconds(50)) }
        #expect(host.fittingSize.height >= empty + 10, "the Notarization row never appeared")
    }

    private static let fine: Set<String> = ["EvidenceView.swift"]

    @Test func noTaskHangsOnAGroupThatStartsEmpty() throws {
        let root = URL(filePath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appending(path: "Sources/ENGFUI")
        let files = try #require(FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil))
            .compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" && !Self.fine.contains($0.lastPathComponent) }
        #expect(files.count > 100)
        for file in files {
            let lines = try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n")
            for start in lines.indices where lines[start].trimmingCharacters(in: .whitespaces) == "Group {" {
                let indent = String(lines[start].prefix { $0 == " " })
                guard let end = lines[start...].firstIndex(where: { $0.hasPrefix(indent + "}") }), end + 1 < lines.count, start + 1 < end else { continue }
                let body = lines[(start + 1)..<end].filter { $0.hasPrefix(indent + "    ") && !$0.hasPrefix(indent + "     ") }
                let isConditional = body.first?.trimmingCharacters(in: .whitespaces).hasPrefix("if ") == true
                let mayBeEmpty = isConditional && !body.contains { $0.contains("} else {") } && body.count <= 3
                let modifiers = lines[(end + 1)...].prefix { $0.hasPrefix(indent + ".") || $0.hasPrefix(indent + " ") || $0.hasPrefix(indent + "}") }
                let hasTask = modifiers.contains { $0.hasPrefix(indent + ".task") || $0.hasPrefix(indent + ".onAppear") }
                #expect(!(mayBeEmpty && hasTask), "\(file.lastPathComponent):\(start + 1)")
            }
        }
    }
}
