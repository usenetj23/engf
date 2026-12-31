import AppKit
import SwiftUI
import Testing
@testable import ENGFUI

@Suite("Outline table keeps no views") @MainActor struct OutlineLeakTests {
    struct Item: Identifiable { let id: Int; var items: [Item] = [] }

    private static func buttons(_ view: NSView) -> [NSButton] { ((view as? NSButton).map { [$0] } ?? []) + view.subviews.flatMap(buttons) }

    @Test func trianglesAreDrawnAndClicked() throws {
        _ = NSApplication.shared
        var rows = (0..<12).map { Item(id: $0, items: [Item(id: 100 + $0)]) }
        func table() -> OutlineTable<Item> {
            OutlineTable(rows: rows, children: \.items, opens: { !$0.items.isEmpty },
                         columns: [OutlineColumn(id: "name", title: "Name", ideal: 200, isFixed: true, order: KeyPathComparator(\.id)) { .text(String($0.id)) }],
                         expanded: [1, 3], selection: .constant([]), sortOrder: .constant([]), layout: .constant(ColumnLayout()))
        }
        let coordinator = OutlineTableCoordinator(table())
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 500), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.documentView = coordinator.outline
        window.contentView = scroll
        for _ in 0..<60 {
            autoreleasepool {
                rows.append(rows.removeFirst())
                coordinator.show(table())
                window.layoutIfNeeded()
                window.displayIfNeeded()
                _ = RunLoop.current.run(mode: .default, before: Date())
            }
        }
        let outline = coordinator.outline
        #expect(Self.buttons(outline).isEmpty)

        let closed = (0..<outline.numberOfRows).first { !outline.isItemExpanded(outline.item(atRow: $0)) && outline.level(forRow: $0) == 0 } ?? 0
        let item = outline.item(atRow: closed)
        func click(_ x: CGFloat) throws {
            let row = outline.rect(ofRow: outline.row(forItem: item))
            for type in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                let event = try #require(NSEvent.mouseEvent(with: type, location: outline.convert(NSPoint(x: x, y: row.midY), to: nil), modifierFlags: [], timestamp: 0,
                                                            windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1))
                if type == .leftMouseDown { outline.mouseDown(with: event) } else { outline.mouseUp(with: event) }
            }
        }
        let triangle = outline.frameOfOutlineCell(atRow: closed)
        #expect(triangle.width > 0)
        try click(triangle.midX)
        #expect(outline.isItemExpanded(item))
        try click(triangle.midX)
        #expect(!outline.isItemExpanded(item))
        #expect(outline.selectedRow == -1)

        let index = try #require(rows.indices.first { rows[$0].id == (outline.view(atColumn: 0, row: closed, makeIfNecessary: true) as? ContentCell).flatMap { Int($0.content.spoken) } })
        rows[index].items = [Item(id: 900), Item(id: 901)]
        coordinator.show(table())
        try click(triangle.midX)
        let row = outline.row(forItem: item)
        #expect((1...2).map { (outline.view(atColumn: 0, row: row + $0, makeIfNecessary: true) as? ContentCell)?.content.spoken } == ["900", "901"])
    }

    private final class CountingHeader: NSTableHeaderView {
        var added = 0
        override func didAddSubview(_ subview: NSView) { super.didAddSubview(subview); added += 1 }
    }

    @Test func updatesLeaveTheHeaderAlone() {
        _ = NSApplication.shared
        var rows = (0..<12).map { id in Item(id: id, items: (1...3).map { Item(id: id * 100 + 1_000 + $0) }) }
        func table() -> OutlineTable<Item> {
            OutlineTable(rows: rows, children: \.items, opens: { !$0.items.isEmpty },
                         columns: (0..<4).map { n in OutlineColumn(id: "c\(n)", title: "C\(n)", ideal: 80, isFixed: n == 0, order: KeyPathComparator(\.id)) { .text(String($0.id)) } },
                         expanded: [1, 3, 5], selection: .constant([]), sortOrder: .constant([]), layout: .constant(ColumnLayout()))
        }
        let coordinator = OutlineTableCoordinator(table()), outline = coordinator.outline, header = CountingHeader()
        outline.headerView = header
        let window = NSWindow(contentRect: NSRect(x: -8000, y: -8000, width: 600, height: 500), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.documentView = outline
        window.contentView = scroll
        func show() { coordinator.show(table()); window.layoutIfNeeded(); window.displayIfNeeded() }
        show()
        header.added = 0
        for round in 0..<20 {
            rows.append(rows.removeFirst())
            if round % 2 == 0 { rows[0].items.append(Item(id: 9_000 + round)) } else { rows[3].items.removeLast() }
            show()
        }
        #expect(header.added == 0)
        outline.beginUpdates()
        outline.endUpdates()
        window.layoutIfNeeded()
        #expect(header.added > 0)
    }

    @Test func rowsReplacedAtTheEndKeepTheScrollPosition() {
        _ = NSApplication.shared
        func rows(_ ids: some Sequence<Int>) -> [Item] { ids.map { Item(id: $0, items: [Item(id: $0 + 1_000)]) } }
        var shown = rows(0..<100)
        func show(open: Set<Int> = []) {
            coordinator.show(table(open))
            window.layoutIfNeeded()
        }
        func table(_ open: Set<Int>) -> OutlineTable<Item> {
            OutlineTable(rows: shown, children: \.items, opens: { !$0.items.isEmpty },
                         columns: [OutlineColumn(id: "name", title: "Name", ideal: 200, isFixed: true, order: KeyPathComparator(\.id)) { .text(String($0.id)) }],
                         expanded: open, selection: .constant([]), sortOrder: .constant([]), layout: .constant(ColumnLayout()))
        }
        let coordinator = OutlineTableCoordinator(table([])), outline = coordinator.outline
        let window = NSWindow(contentRect: NSRect(x: -8000, y: -8000, width: 600, height: 500), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.documentView = outline
        window.contentView = scroll
        show(open: Set(0..<100))
        show()
        outline.scrollRowToVisible(99)
        window.layoutIfNeeded()
        let end = scroll.contentView.bounds.minY, last = outline.item(atRow: 99) as AnyObject?
        #expect(end > 0)
        shown = Array(shown.dropLast(10)) + rows(200..<210)
        show()
        #expect(outline.numberOfRows == 100 && outline.item(atRow: 99) as AnyObject? !== last)
        #expect(scroll.contentView.bounds.minY == end)
    }

    @Test func rowsThatMoveKeepTheirViews() throws {
        _ = NSApplication.shared
        var numbers = LiveUpdateTests.Generator(state: 7)
        var rows = (0..<12).map { id in Item(id: id, items: (1...3).map { Item(id: id * 100 + 1_000 + $0) }) }
        var expanded: Set<Int> = [1, 3], next = 50
        func table() -> OutlineTable<Item> {
            OutlineTable(rows: rows, children: \.items, opens: { !$0.items.isEmpty },
                         columns: [OutlineColumn(id: "name", title: "Name", ideal: 200, isFixed: true, order: KeyPathComparator(\.id)) { .text(String($0.id)) }],
                         expanded: expanded, selection: .constant([]), sortOrder: .constant([]), layout: .constant(ColumnLayout()))
        }
        let coordinator = OutlineTableCoordinator(table()), outline = coordinator.outline
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 900), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.documentView = outline
        window.contentView = scroll
        func show() { coordinator.show(table()); window.layoutIfNeeded() }
        func texts() -> [String] {
            (0..<outline.numberOfRows).map { ((outline.view(atColumn: 0, row: $0, makeIfNecessary: true) as? ContentCell)?.content.spoken).map { "\($0)" } ?? "none" }
        }
        func views() -> [ObjectIdentifier] { (0..<outline.numberOfRows).compactMap { outline.rowView(atRow: $0, makeIfNecessary: true).map(ObjectIdentifier.init) } }
        show()
        let before = views()
        rows.append(rows.removeFirst())
        rows[0].items.reverse()
        show()
        #expect(before.count == 18 && Set(views()) == Set(before))
        let kept = Set(views())
        let last = rows.index(before: rows.endIndex), items = rows[last].items
        rows[last].items = []
        show()
        #expect(kept.subtracting(views()).count <= 1 + (expanded.contains(rows[last].id) ? items.count : 0))
        rows[last].items = items
        show()

        let places = views()
        rows[4...].reverse()
        show()
        #expect(views() == places)

        for round in 0..<400 {
            switch Int.random(in: 0..<7, using: &numbers) {
            case 0: rows.shuffle(using: &numbers)
            case 1: rows.insert(Item(id: next, items: [Item(id: next * 100 + 1_001)]), at: Int.random(in: 0...rows.count, using: &numbers)); next += 1
            case 2: if rows.count > 1 { rows.remove(at: Int.random(in: rows.indices, using: &numbers)) }
            case 3: for index in rows.indices { rows[index].items.shuffle(using: &numbers) }
            case 4: if let index = rows.indices.randomElement(using: &numbers) { rows[index].items.append(Item(id: 100_000 + round)) }
            case 5: if let index = rows.indices.randomElement(using: &numbers), !rows[index].items.isEmpty { rows[index].items.removeFirst() }
            default: if let id = rows.randomElement(using: &numbers)?.id { expanded.formSymmetricDifference([id]) }
            }
            show()
            let wanted = rows.flatMap { row in [row.id] + (expanded.contains(row.id) ? row.items.map(\.id) : []) }.map(String.init)
            #expect(texts() == wanted, "round \(round)")
        }
    }
}
