import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("MCP hints on screen") struct MCPHintsTests {
    @Test func everyKindHasASymbolOfTheSystem() {
        for kind in MCPHint.Kind.allCases {
            #expect(NSImage(systemSymbolName: MCPHintsSection.symbol(kind), accessibilityDescription: nil) != nil, "\(kind)")
        }
    }

    @Test func snapshotHints() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let hints = [
            MCPHint(kind: .package, detail: "@modelcontextprotocol/server-filesystem"), MCPHint(kind: .plainHTTPLocal, detail: "192.168.1.20"),
            MCPHint(kind: .keyInEnvironment, detail: "GITHUB_TOKEN"), MCPHint(kind: .wholeDisk, detail: "/"), MCPHint(kind: .wholeHome, detail: "${HOME}"),
        ]
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(Form { MCPHintsSection(hints: hints) }.formStyle(.grouped), size: CGSize(width: 320, height: 360), appearance: scheme,
                                     to: URL(fileURLWithPath: dir).appendingPathComponent("mcp-hints-\(name).png"))
        }
    }

    @Test func theProblemsTakeRoomOnlyWhenThereAreSome() {
        _ = NSApplication.shared
        func height(_ problems: [MCPSettingsProblem]) -> CGFloat { NSHostingView(rootView: MCPProblemsBar(problems: problems).frame(width: 600)).fittingSize.height }
        let one = MCPSettingsProblem(kind: .fileUnreadable, client: "Cursor", file: "/f"), many = (0..<20).map { MCPSettingsProblem(kind: .entryUnreadable, client: "Codex", file: "/f", name: "\($0)") }
        #expect(height([]) == 0 && height([one]) > 20)
        #expect(height(many) == height(Array(many.prefix(5))))
    }

    @Test func snapshotProblems() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let problems = MCPSettingsProblem.Kind.allCases.map { MCPSettingsProblem(kind: $0, client: "Codex", file: "/Users/me/.codex/config.toml", name: "files") }
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(VStack(spacing: 0) { Color.clear; MCPProblemsBar(problems: problems) }, size: CGSize(width: 760, height: 190), appearance: scheme,
                                     to: URL(fileURLWithPath: dir).appendingPathComponent("mcp-problems-\(name).png"))
        }
    }
}
