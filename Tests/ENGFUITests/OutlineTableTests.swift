import AppKit
import SwiftUI
import Testing
@testable import ENGFUI

@Suite("Outline table") @MainActor struct OutlineTableTests {
    struct Item: Identifiable { let id: String; var value = 0; var items: [Item] = [] }

    @MainActor final class Host {
        var rows: [Item] = []
        var expanded: Set<String> = []
        var selection: String?
        var several: Binding<Set<String>>?
        var order = [KeyPathComparator(\Item.id)]
        var layout = ColumnLayout()
        var extraAvailable = true
        var performed: [String] = [], opened: [String] = [], menus: [String?] = []

        var table: OutlineTable<Item> {
            OutlineTable(rows: rows, children: \.items, opens: { !$0.items.isEmpty }, columns: [
                OutlineColumn(id: "name", title: "Name", ideal: 200, isFixed: true, order: KeyPathComparator(\.id)) { .text($0.id) },
                OutlineColumn(id: "value", title: "Value", ideal: 80, order: KeyPathComparator(\.value)) { .text(String($0.value)) },
                OutlineColumn(id: "button", title: "Button", ideal: 80, order: KeyPathComparator(\.value)) { _ in
                    CellContent(parts: [.button(symbol: "checkmark.circle", color: .red, .init(id: "allow", label: "Allow"))])
                },
                OutlineColumn(id: "extra", title: "Extra", ideal: 80, isShownByDefault: false, isAvailable: extraAvailable, order: KeyPathComparator(\.value)) { .text(String($0.value)) }
            ], expanded: expanded, setExpanded: { id, open in if open { self.expanded.insert(id) } else { self.expanded.remove(id) } },
                         selection: several ?? Binding(get: { self.selection }, set: { self.selection = $0 }).asSet(), sortOrder: Binding(get: { self.order }, set: { self.order = $0 }),
                         layout: Binding(get: { self.layout }, set: { self.layout = $0 }), menu: { self.menus.append($0?.id); return NSMenu() },
                         open: { self.opened.append($0.id) }, perform: { self.performed.append("\($0) \($1.id)") })
        }
    }

    private func shown(_ host: Host) -> (OutlineTableCoordinator<Item>, NSWindow) {
        _ = NSApplication.shared
        let coordinator = OutlineTableCoordinator(host.table)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.documentView = coordinator.outline
        window.contentView = scroll
        coordinator.show(host.table)
        window.layoutIfNeeded()
        return (coordinator, window)
    }

    private func text(_ outline: NSOutlineView, _ row: Int, _ column: String) -> String? {
        (outline.view(atColumn: outline.column(withIdentifier: .init(column)), row: row, makeIfNecessary: true) as? ContentCell)?.content.spoken
    }

    @Test("a stored column whose feature is off is left out, kept in the layout, and shown again when it is on")
    func unavailableColumnSurvives() {
        let host = Host()
        host.rows = [Item(id: "a", value: 1)]
        host.layout.shown["extra"] = true
        host.extraAvailable = false
        let (table, window) = shown(host)

        #expect(table.outline.tableColumn(withIdentifier: .init("extra"))?.isHidden != false)
        #expect(host.layout.shown["extra"] == true)

        host.extraAvailable = true
        table.show(host.table)

        #expect(table.outline.tableColumn(withIdentifier: .init("extra"))?.isHidden == false)
        #expect(host.layout.shown["extra"] == true)
        window.close()
    }

    @Test("every second row is striped, also after rows left, came or opened, and the table draws no stripes below them")
    func stripesFollowTheRows() {
        let host = Host()
        host.rows = ["a", "b", "c", "d"].map { Item(id: $0, items: $0 == "a" ? [Item(id: "a1")] : []) }
        let (table, window) = shown(host)
        func stripes() -> [Bool] {
            (0..<table.outline.numberOfRows).map { (table.outline.rowView(atRow: $0, makeIfNecessary: true) as? OutlineRowView)?.isStriped ?? false }
        }
        #expect(stripes() == [false, true, false, true])
        #expect(!table.outline.usesAlternatingRowBackgroundColors)

        table.outline.expandItem(table.outline.item(atRow: 0))
        #expect(stripes() == [false, true, false, true, false])

        host.rows.remove(at: 1)
        table.show(host.table)
        #expect(stripes() == [false, true, false, true])
        window.close()
    }

    @Test("a changed value reaches its cell in the same view")
    func valueChange() {
        let host = Host()
        host.rows = [Item(id: "a", value: 1), Item(id: "b", value: 2)]
        let (table, window) = shown(host)
        let cell = table.outline.view(atColumn: 1, row: 0, makeIfNecessary: true)

        host.rows[0].value = 7
        table.show(host.table)

        #expect(text(table.outline, 0, "value") == "7")
        #expect(table.outline.view(atColumn: 1, row: 0, makeIfNecessary: false) === cell)
        withExtendedLifetime(window) {}
    }

    @Test("VoiceOver opens and closes a group through its row, without the system's triangle")
    func disclosureForVoiceOver() throws {
        let host = Host()
        host.rows = [Item(id: "g", items: [Item(id: "a")]), Item(id: "b")]
        let (table, window) = shown(host)
        let group = try #require(table.outline.rowView(atRow: 0, makeIfNecessary: true) as? OutlineRowView)
        let plain = try #require(table.outline.rowView(atRow: 1, makeIfNecessary: true) as? OutlineRowView)
        #expect(!group.isAccessibilityDisclosed())
        #expect(group.accessibilityCustomActions()?.map(\.name) == ["Expand"])
        #expect(plain.accessibilityCustomActions()?.isEmpty ?? true)

        group.setAccessibilityDisclosed(true)

        #expect(host.expanded == ["g"])
        #expect(table.outline.numberOfRows == 3)
        let opened = try #require(table.outline.rowView(atRow: 0, makeIfNecessary: true) as? OutlineRowView)
        #expect(opened.isAccessibilityDisclosed())
        #expect(opened.accessibilityCustomActions()?.map(\.name) == ["Collapse"])
        #expect((table.outline.rowView(atRow: 1, makeIfNecessary: true) as? OutlineRowView)?.accessibilityDisclosureLevel() == 1)
        withExtendedLifetime(window) {}
    }

    @Test("a cell that is only a checkbox is one for VoiceOver, and a press toggles it")
    func checkboxCell() {
        let cell = ContentCell(frame: .zero)
        var performed: [String] = []
        cell.perform = { performed.append($0) }
        cell.content = .checkbox(true, .init(id: "show", label: "Show series"))
        #expect(cell.accessibilityRole() == .checkBox)
        #expect(cell.accessibilityLabel() == "Show series")
        #expect((cell.accessibilityValue() as? NSNumber)?.boolValue == true)
        #expect(cell.accessibilityPerformPress())
        #expect(performed == ["show"])

        cell.content = .text("Plain")
        #expect(cell.accessibilityRole() == .staticText)
        #expect(!cell.accessibilityPerformPress())
    }

    @Test("rows that changed inside a closed group are right when it opens")
    func closedGroup() {
        let host = Host()
        host.rows = [Item(id: "g", items: [Item(id: "a", value: 1), Item(id: "b", value: 2)]), Item(id: "h", items: [Item(id: "x")])]
        host.expanded = ["g"]
        let (table, window) = shown(host)
        #expect(table.outline.numberOfRows == 4)
        host.expanded = []
        table.show(host.table)
        #expect(table.outline.numberOfRows == 2)

        host.rows[0].items = [Item(id: "c", value: 3), Item(id: "b", value: 5), Item(id: "a", value: 1)]
        table.show(host.table)
        table.outline.expandItem(table.outline.item(atRow: 0))

        #expect(host.expanded == ["g"])
        #expect((0..<table.outline.numberOfRows).map { text(table.outline, $0, "name") } == ["g", "c", "b", "a", "h"])
        #expect(text(table.outline, 2, "value") == "5")
        withExtendedLifetime(window) {}
    }

    @Test("a new order inside an open group shows, also when the groups move with it")
    func reorderInside() {
        let host = Host()
        host.rows = [Item(id: "g", items: [Item(id: "a"), Item(id: "b"), Item(id: "c")]), Item(id: "h", items: [Item(id: "x"), Item(id: "y")])]
        host.expanded = ["g", "h"]
        let (table, window) = shown(host)
        func names() -> [String?] { (0..<table.outline.numberOfRows).map { text(table.outline, $0, "name") } }
        #expect(names() == ["g", "a", "b", "c", "h", "x", "y"])

        host.rows[0].items = [Item(id: "c"), Item(id: "a"), Item(id: "b")]
        table.show(host.table)
        #expect(names() == ["g", "c", "a", "b", "h", "x", "y"])

        host.rows = [Item(id: "h", items: [Item(id: "y"), Item(id: "x")]), Item(id: "g", items: [Item(id: "b"), Item(id: "c"), Item(id: "a")])]
        table.show(host.table)
        #expect(names() == ["h", "y", "x", "g", "b", "c", "a"])

        host.expanded = ["h"]
        table.show(host.table)
        host.rows[1].items = [Item(id: "a"), Item(id: "b"), Item(id: "c")]
        table.show(host.table)
        table.outline.expandItem(table.outline.item(atRow: 3))
        #expect(names() == ["h", "y", "x", "g", "a", "b", "c"])
        table.show(host.table)
        #expect(names() == ["h", "y", "x", "g", "a", "b", "c"])
        withExtendedLifetime(window) {}
    }

    @Test("the selection and open groups stay with their rows when the order changes")
    func reorder() {
        let host = Host()
        host.rows = [Item(id: "a"), Item(id: "g", items: [Item(id: "x")])]
        host.expanded = ["g"]
        host.selection = "a"
        let (table, window) = shown(host)

        host.rows.reverse()
        table.show(host.table)

        #expect(text(table.outline, table.outline.selectedRow, "name") == "a")
        #expect(table.outline.numberOfRows == 3)
        #expect(host.selection == "a")
        withExtendedLifetime(window) {}
    }

    @Test("a click on a button acts on its row without selecting it")
    func click() throws {
        let host = Host()
        host.rows = [Item(id: "a"), Item(id: "b")]
        let (table, window) = shown(host)
        let cell = try #require(table.outline.view(atColumn: 2, row: 1, makeIfNecessary: true) as? ContentCell)
        func event(_ type: NSEvent.EventType, _ point: NSPoint) throws -> NSEvent {
            try #require(NSEvent.mouseEvent(with: type, location: cell.convert(point, to: nil), modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber,
                                            context: nil, eventNumber: 0, clickCount: 1, pressure: 1))
        }
        let button = NSPoint(x: 9, y: cell.bounds.midY)

        let target = try #require(window.contentView?.hitTest(cell.convert(button, to: window.contentView?.superview)))
        target.mouseDown(with: try event(.leftMouseDown, button))
        target.mouseUp(with: try event(.leftMouseUp, button))
        #expect(host.performed == ["allow b"])
        #expect(host.selection == nil)

        target.mouseDown(with: try event(.leftMouseDown, button))
        target.mouseUp(with: try event(.leftMouseUp, NSPoint(x: 60, y: cell.bounds.midY)))
        #expect(host.performed == ["allow b"])
        #expect(cell.action(at: cell.convert(NSPoint(x: 60, y: cell.bounds.midY), to: nil)) == nil)
        #expect(cell.accessibilityCustomActions()?.map(\.name) == ["Allow"])

        target.mouseDown(with: try event(.leftMouseDown, button))
        host.rows.reverse()
        table.show(host.table)
        #expect(cell.action(at: cell.convert(button, to: nil)) != nil)
        target.mouseUp(with: try event(.leftMouseUp, button))
        #expect(host.performed == ["allow b"])
    }

    @Test("sorting by a header, the header's menu and the row's menu reach the owner")
    func headers() throws {
        let host = Host()
        host.rows = [Item(id: "a"), Item(id: "b")]
        let (table, window) = shown(host)

        table.outline.sortDescriptors = [NSSortDescriptor(key: "value", ascending: false)]
        #expect(host.order == [KeyPathComparator(\Item.value, order: .reverse)])

        let menu = try #require(table.outline.headerView?.menu)
        table.menuNeedsUpdate(menu)
        #expect(menu.items.map(\.title) == ["Value", "Button", "Extra"])
        #expect(menu.items.map(\.state) == [.on, .on, .off])
        menu.performActionForItem(at: 2)
        table.show(host.table)
        #expect(table.outline.tableColumns.filter { !$0.isHidden }.map(\.identifier.rawValue) == ["name", "value", "button", "extra"])

        let cell = try #require(table.outline.view(atColumn: 0, row: 1, makeIfNecessary: true))
        let click = try #require(NSEvent.mouseEvent(with: .rightMouseDown, location: cell.convert(NSPoint(x: 5, y: 5), to: nil), modifierFlags: [], timestamp: 0,
                                                    windowNumber: window.windowNumber, context: nil, eventNumber: 0, clickCount: 1, pressure: 1))
        _ = table.outline.menu(for: click)
        #expect(host.menus == ["b"])
    }

    @Test("the columns follow the stored layout, and a fit widens one to its text")
    func layout() {
        let host = Host()
        host.rows = [Item(id: String(repeating: "wide ", count: 20))]
        host.layout.order = ["name", "button", "value"]
        host.layout.widths = ["button": 120]
        let (table, window) = shown(host)

        #expect(table.outline.tableColumns.map(\.identifier.rawValue) == ["name", "button", "extra", "value"])
        #expect(table.outline.tableColumns[1].width == 120)
        #expect(table.outlineView(table.outline, sizeToFitWidthOfColumn: 0) > 400)
        withExtendedLifetime(window) {}
    }

    @Test("a short text keeps its length beside a long one")
    func shares() {
        #expect(ContentCell.shares(of: [300, 20], in: 120) == [100, 20])
        #expect(ContentCell.shares(of: [300, 200], in: 120) == [60, 60])
        #expect(ContentCell.shares(of: [30, 20], in: 120) == [30, 20])
        #expect(ContentCell.shares(of: [30], in: -5) == [0])
    }

    @MainActor private final class Drag: NSObject, @preconcurrency NSDraggingInfo {
        let draggingPasteboard = NSPasteboard.withUniqueName()
        var draggingLocation = NSPoint.zero
        init(_ texts: [String]) { draggingPasteboard.clearContents(); draggingPasteboard.writeObjects(texts.map { $0 as NSString }) }
        var draggingDestinationWindow: NSWindow? { nil }
        var draggingSourceOperationMask: NSDragOperation { .every }
        var draggedImageLocation: NSPoint { .zero }
        var draggedImage: NSImage? { nil }
        var draggingSource: Any? { nil }
        var draggingSequenceNumber: Int { 1 }
        var draggingFormation: NSDraggingFormation = .none
        var animatesToDestination = false
        var numberOfValidItemsForDrop = 1
        var springLoadingHighlight: NSSpringLoadingHighlight { .none }
        func slideDraggedImage(to screenPoint: NSPoint) {}
        func enumerateDraggingItems(options: NSDraggingItemEnumerationOptions, for view: NSView?, classes: [AnyClass], searchOptions: [NSPasteboard.ReadingOptionKey: Any],
                                    using block: (NSDraggingItem, Int, UnsafeMutablePointer<ObjCBool>) -> Void) {}
        func resetSpringLoading() {}
    }

    @Test("several rows are selected together, and Delete asks for all of them")
    func multipleSelection() throws {
        let host = Host()
        host.rows = [Item(id: "a"), Item(id: "b"), Item(id: "c")]
        var selection: Set<String> = ["a"], deleted = 0
        host.several = Binding(get: { selection }, set: { selection = $0 })
        var table = host.table
        table.style.allowsMultipleSelection = true
        table.delete = { deleted += 1 }
        let (coordinator, window) = shown(host)
        coordinator.show(table)
        #expect(coordinator.outline.selectedRowIndexes == [0])

        coordinator.outline.selectRowIndexes([0, 2], byExtendingSelection: false)
        #expect(selection == ["a", "c"])

        let key = try #require(NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [], timestamp: 0, windowNumber: window.windowNumber, context: nil,
                                                characters: "\u{7F}", charactersIgnoringModifiers: "\u{7F}", isARepeat: false, keyCode: 51))
        coordinator.outline.keyDown(with: key)
        #expect(deleted == 1)
    }

    @Test("a row is dropped between rows, or onto one that takes it")
    func dragging() throws {
        let host = Host()
        host.rows = [Item(id: "head"), Item(id: "a"), Item(id: "b")]
        var between: [String] = [], onto: [String] = []
        var table = host.table
        table.drag = { $0.id == "head" ? nil : "row:\($0.id)" }
        table.drop = OutlineDrop(between: { between.append("\($0) \($1.joined(separator: ","))") }, accepts: { $0.id == "head" },
                                 onto: { onto.append("\($0.id) \($1.joined(separator: ","))"); return true })
        let (coordinator, window) = shown(host)
        coordinator.show(table)
        let outline = coordinator.outline
        func item(_ row: Int) throws -> Any { try #require(outline.item(atRow: row)) }

        #expect(coordinator.outlineView(outline, pasteboardWriterForItem: try item(0)) == nil)
        #expect(coordinator.outlineView(outline, pasteboardWriterForItem: try item(2)) as? String == "row:b")

        let drag = Drag(["row:b"])
        #expect(coordinator.outlineView(outline, validateDrop: drag, proposedItem: try item(1), proposedChildIndex: NSOutlineViewDropOnItemIndex) == .move)
        #expect(coordinator.outlineView(outline, acceptDrop: drag, item: nil, childIndex: 1))
        #expect(coordinator.outlineView(outline, acceptDrop: drag, item: try item(0), childIndex: NSOutlineViewDropOnItemIndex))
        #expect(between == ["1 row:b"])
        #expect(onto == ["head row:b"])
        #expect(!coordinator.outlineView(outline, acceptDrop: Drag([]), item: nil, childIndex: 1))
        withExtendedLifetime(window) {}
    }

    @Test("the fill column takes the room the others leave, also after the window changed")
    func fillColumn() throws {
        let host = Host()
        host.rows = [Item(id: "a")]
        var table = host.table
        table.style.fillColumn = "name"
        table.style.autoresizing = .noColumnAutoresizing
        let (coordinator, window) = shown(host)
        coordinator.show(table)
        func overhang() throws -> CGFloat { coordinator.outline.frame.width - (try #require(coordinator.outline.superview)).bounds.width }
        for width: CGFloat in [900, 500, 1_200] {
            window.setContentSize(NSSize(width: width, height: 300))
            window.layoutIfNeeded()
            #expect(try overhang() <= 0)
            #expect(coordinator.outline.tableColumns[1].width == 80)
        }
        #expect(coordinator.outline.tableColumns[0].width > 700)
    }

    @Test("a row keeps the background it is given when it changes")
    func background() throws {
        let host = Host()
        host.rows = [Item(id: "a", value: 1)]
        var table = host.table
        table.rowBackground = { OutlineRowBackground(fill: $0.value == 1 ? .red : .blue) }
        let (coordinator, window) = shown(host)
        coordinator.show(table)
        coordinator.outline.reloadData()
        let row = try #require(coordinator.outline.rowView(atRow: 0, makeIfNecessary: true) as? OutlineRowView)
        #expect(row.own?.fill == .red)

        host.rows[0].value = 2
        var next = host.table
        next.rowBackground = table.rowBackground
        coordinator.show(next)
        #expect(row.own?.fill == .blue)
        withExtendedLifetime(window) {}
    }

    @Test("a symbol in a translucent colour is as light as the colour, not black")
    func symbolColour() throws {
        let cell = ContentCell(frame: NSRect(x: 0, y: 0, width: 40, height: 40))
        cell.content = CellContent(parts: [.symbol("square.fill", color: NSColor.black.withAlphaComponent(0.5), size: 24)])
        let image = try #require(cell.bitmapImageRepForCachingDisplay(in: cell.bounds))
        cell.cacheDisplay(in: cell.bounds, to: image)
        let alphas = (0..<image.pixelsWide).compactMap { image.colorAt(x: $0, y: image.pixelsHigh / 2)?.alphaComponent }
        let strongest = try #require(alphas.max())
        #expect(abs(strongest - 0.5) < 0.05)
    }

    @Test("the shade of a row follows the theme after it was made")
    func shadeFollowsTheme() throws {
        let row = OutlineRowView(frame: NSRect(x: 0, y: 0, width: 100, height: 20))
        var shade: OutlineRowBackground?
        try #require(NSAppearance(named: .darkAqua)).performAsCurrentDrawingAppearance { shade = OutlineRowBackground(fill: .labelColor, fillOpacity: 0.5) }
        row.own = shade
        row.appearance = NSAppearance(named: .aqua)
        let image = try #require(row.bitmapImageRepForCachingDisplay(in: row.bounds))
        row.cacheDisplay(in: row.bounds, to: image)
        let colour = try #require(image.colorAt(x: image.pixelsWide / 2, y: image.pixelsHigh / 2)?.usingColorSpace(.deviceRGB))
        #expect(colour.alphaComponent > 0.3)
        #expect(colour.redComponent < 0.5)
    }

    @Test("updates leave no header objects behind")
    func steadyHeaders() {
        let host = Host()
        host.rows = [Item(id: "a"), Item(id: "b")]
        let (table, window) = shown(host)
        let before = table.outline.headerView?.subviews.map(ObjectIdentifier.init)

        for round in 1...20 {
            host.rows = host.rows.reversed()
            host.rows[0].value = round
            table.show(host.table)
        }

        #expect(table.outline.headerView?.subviews.map(ObjectIdentifier.init) == before)
        withExtendedLifetime(window) {}
    }

    @Test("a double click edits the entry in its place; Escape leaves it as it was")
    func edit() throws {
        let host = Host()
        host.rows = [Item(id: "a", value: 1), Item(id: "b", value: 2)]
        var saved: [String] = []
        var table = host.table
        table.edit = OutlineEdit(column: "name", text: \.id, commit: { saved.append("\($0.id) \($1)"); return true })
        let (coordinator, window) = shown(host)
        coordinator.show(table)
        let outline = coordinator.outline

        host.selection = "b"
        outline.selectRowIndexes([1], byExtendingSelection: false)
        outline.openSelected()
        let field = try #require(outline.subviews.compactMap { $0 as? NSTextField }.first)
        #expect(field.stringValue == "b")
        field.stringValue = " c "
        coordinator.controlTextDidEndEditing(Notification(name: NSControl.textDidEndEditingNotification, object: field))
        #expect(saved == ["b c"] && field.superview == nil)

        outline.openSelected()
        let second = try #require(outline.subviews.compactMap { $0 as? NSTextField }.first)
        second.stringValue = "d"
        _ = coordinator.control(second, textView: NSTextView(), doCommandBy: #selector(NSResponder.cancelOperation))
        #expect(saved == ["b c"] && second.superview == nil)
        withExtendedLifetime(window) {}
    }
}

@Suite("Column layout") struct ColumnLayoutTests {
    @Test("the order, widths and visibility SwiftUI saved are taken over")
    func swiftUI() {
        let json = #"{"columnOrder":[{"base":{"explicit":{"_0":"name"}}},{"base":{"explicit":{"_0":"port"}}},{"base":{"explicit":{"_0":"rule"}}}],"perColumnState":[{"base":{"explicit":{"_0":"port"}}},{"currentWidth":110,"visibility":{"automatic":{}}},{"base":{"explicit":{"_0":"history"}}},{"currentWidth":60,"visibility":{"visible":{}}},{"base":{"explicit":{"_0":"rule"}}},{"visibility":{"hidden":{}}}]}"#

        let layout = ColumnLayout(swiftUI: Data(json.utf8))

        #expect(layout.order == ["name", "port", "rule"])
        #expect(layout.widths == ["port": 110, "history": 60])
        #expect(layout.shown == ["history": true, "rule": false])
        #expect(ColumnLayout(stored: layout.stored) == layout)
        #expect(ColumnLayout(stored: Data(json.utf8)) == nil)
        #expect(ColumnLayout(swiftUI: Data("[1]".utf8)) == ColumnLayout())
    }

    @Test("what SwiftUI itself writes is read")
    @MainActor func current() throws {
        struct Row: Identifiable { let id: String }
        var customization = TableColumnCustomization<Row>()
        customization[visibility: "sent"] = .hidden
        customization[visibility: "address"] = .visible

        #expect(ColumnLayout(swiftUI: try JSONEncoder().encode(customization)).shown == ["sent": false, "address": true])
    }

    @Test("a column of a later version goes after the one it follows by default")
    func arranged() {
        var layout = ColumnLayout()
        layout.order = ["a", "c", "b", "gone"]
        #expect(layout.arranged(["a", "b", "new", "c"]) == ["a", "c", "b", "new"])
    }
}
