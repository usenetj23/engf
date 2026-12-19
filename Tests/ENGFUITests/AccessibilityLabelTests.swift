import Foundation
import SwiftUI
import Testing
@testable import ENGFUI

@Suite("Accessibility labels and reduced motion") struct AccessibilityLabelTests {
    private static let sources = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .appendingPathComponent("../../Sources/ENGFUI").standardizedFileURL
    private static let window = 4

    private static func swiftFiles() -> [URL] {
        let walker = FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)
        return (walker?.allObjects as? [URL] ?? []).filter { $0.pathExtension == "swift" }
    }

    static func unnamedIconButtons(in text: String, file: String) -> [String] {
        let lines = text.components(separatedBy: "\n")
        var found: [String] = []
        for (index, line) in lines.enumerated()
        where line.contains("label: { Image(systemName") || (line.contains("Button") && line.contains(") { Image(systemName")) {
            let nearby = lines[index..<min(lines.count, index + window + 1)].joined(separator: "\n")
            if !nearby.contains("accessibilityLabel") && !nearby.contains("labelStyle(.iconOnly)") {
                found.append("\(file):\(index + 1)")
            }
        }
        return found
    }

    @Test func iconOnlyButtonsAreNamed() throws {
        let files = Self.swiftFiles()
        #expect(files.count > 100)
        var unnamed: [String] = []
        for url in files {
            unnamed += Self.unnamedIconButtons(in: try String(contentsOf: url, encoding: .utf8), file: url.lastPathComponent)
        }
        #expect(unnamed.isEmpty, "\(unnamed)")
    }

    @Test func theCheckFindsAnUnnamedButton() {
        let bad = "Button { close() } label: { Image(systemName: \"xmark\") }\n    .buttonStyle(.plain)"
        let good = "Button(\"Close\", systemImage: \"xmark\") { close() }\n    .labelStyle(.iconOnly)"
        let named = "Button { close() } label: { Image(systemName: \"xmark\") }\n    .accessibilityLabel(\"Close\")"
        #expect(Self.unnamedIconButtons(in: bad, file: "x") == ["x:1"])
        #expect(Self.unnamedIconButtons(in: good, file: "x").isEmpty)
        #expect(Self.unnamedIconButtons(in: named, file: "x").isEmpty)
    }

    @MainActor @Test func reducedMotionDropsTheAnimation() {
        #expect(Motion.animation(Motion.disclosure, reduceMotion: true) == nil)
        #expect(Motion.animation(Motion.disclosure, reduceMotion: false) == Motion.disclosure)
    }
}
