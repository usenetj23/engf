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
    }
}
