import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Rules list", .serialized) @MainActor struct RulesTableTests {
    private func all<V: NSView>(_ type: V.Type, in view: NSView) -> [V] { ((view as? V).map { [$0] } ?? []) + view.subviews.flatMap { all(type, in: $0) } }
    private func settle() { for _ in 0..<12 { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) } }

    private func shown(_ model: AppModel) throws -> (ListOutlineView, NSWindow) {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 1_400, height: 800), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: NavigationStack { RulesScreen() }.environment(model))
        window.orderFront(nil)
        settle()
        let content = try #require(window.contentView)
        return (try #require(all(ListOutlineView.self, in: content).first), window)
    }

    private func cell(_ outline: NSOutlineView, _ row: Int, _ column: String) -> ContentCell? {
        outline.view(atColumn: outline.column(withIdentifier: .init(column)), row: row, makeIfNecessary: true) as? ContentCell
    }

    private func model() -> (AppModel, RuleGroup) {
        let model = AppModel.preview
        let group = RuleGroup(name: "Work", color: .blue, sortOrder: 1)
        model.groups = [RuleGroup(name: "Home", color: .green, sortOrder: 0), group]
        model.rules = (0..<3).map { index in
            Rule(action: index == 2 ? .deny : .allow, condition: RuleCondition(app: .app(AppRef(name: "App \(index)", bundleID: "com.example.rulestable\(index)")), server: .domain("host\(index).example.com")),
                 groupID: model.groups[index == 1 ? 1 : 0].id)
        }
        return (model, group)
    }

    @Test("choosing another list shows its rules in the same table")
    func scopes() throws {
        let (model, group) = model()
        let (outline, window) = try shown(model)
        defer { window.orderOut(nil) }
        #expect(outline.numberOfRows == 3)

        model.rulesScope = .group(group.id)
        settle()
        #expect(outline.numberOfRows == 1)
        #expect(cell(outline, 0, "server")?.content.spoken.contains("host1.example.com") == true)

        model.rulesScope = .smart(.denied)
        settle()
        #expect(outline.numberOfRows == 1)
        #expect(cell(outline, 0, "server")?.content.spoken.contains("host2.example.com") == true)
        #expect(outline.window === window)
    }

    @Test("the checkbox turns its rule off, and the cell follows")
    func checkbox() throws {
        let (model, _) = model()
        let (outline, window) = try shown(model)
        defer { window.orderOut(nil) }
        let cell = try #require(cell(outline, 0, "enabled"))
        let action = try #require(cell.content.parts.compactMap(\.action).first)
        #expect(cell.content.label == "On")

        cell.perform(action.id)
        settle()

        #expect(model.rules.filter { !$0.isEnabled }.count == 1)
        #expect(self.cell(outline, 0, "enabled")?.content.label == "Off")
    }

    @Test("new matches reach the row without the list being built again")
    func matches() throws {
        let (model, _) = model()
        let (outline, window) = try shown(model)
        defer { window.orderOut(nil) }
        let before = try #require(cell(outline, 0, "matches"))
        #expect(before.content.spoken == "0")

        let matches = model.rules.map { ($0.id, (count: 7, at: Date())) }
        model.recordMatches(ofRules: Dictionary(uniqueKeysWithValues: matches), ofBlocklists: [:])
        settle()

        #expect(cell(outline, 0, "matches") === before)
        #expect(before.content.spoken.hasPrefix("7"))
    }

    @Test("the direction is a word in a tag, in a color of its own unless it is the usual one")
    func directions() throws {
        let (model, _) = model()
        for (index, direction) in [DirectionMatcher.outgoing, .incoming, .both].enumerated() { model.rules[index].condition.direction = direction }
        let (outline, window) = try shown(model)
        defer { window.orderOut(nil) }
        let cells = (0..<3).compactMap { row in cell(outline, row, "direction") }
        #expect(cells.count == 3)
        for (word, color) in [("Outgoing", NSColor.secondaryLabelColor), ("Incoming", NSColor(Theme.incoming)), ("Both", NSColor(Theme.bothDirections))] {
            #expect(cells.contains { $0.content.parts == [.tag(word, color: color)] })
        }
        #expect(Set(cells.map(\.content.spoken)) == ["Outgoing", "Incoming", "Both directions"])
        for cell in cells { #expect(CellContent.directionMinimum >= ContentCell.width(of: cell.content)) }
    }

    @Test("a separator is a row with its name, its switch and what it holds")
    func separator() throws {
        let (model, _) = model()
        let separator = model.addSeparator(name: "Office", color: .purple)
        model.assign([model.rules[0].id], toSeparator: separator.id)
        let (outline, window) = try shown(model)
        defer { window.orderOut(nil) }
        let row = try #require((0..<outline.numberOfRows).first { cell(outline, $0, "application")?.content.spoken == "Office, 1" })
        #expect((outline.rowView(atRow: row, makeIfNecessary: true) as? OutlineRowView)?.own?.fill != nil)

        let name = try #require(cell(outline, row, "application")), rows = outline.numberOfRows
        name.perform(RuleColumns.Action.toggle.rawValue)
        settle()
        #expect(outline.numberOfRows == rows - 1)

        try #require(cell(outline, row, "enabled")).perform(RuleColumns.Action.enable.rawValue)
        settle()
        #expect(model.ruleSeparators.first { $0.id == separator.id }?.isActive == false)
    }
}
