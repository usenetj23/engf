import AppKit
import SwiftUI

final class OutlineTableCoordinator<Row: Identifiable>: NSObject, NSOutlineViewDataSource, NSOutlineViewDelegate, NSMenuDelegate, NSTextFieldDelegate {
    final class Node: NSObject {
        var row: Row
        var children: [Node] = []
        init(_ row: Row) { self.row = row }
    }

    let outline = ListOutlineView()
    private var table: OutlineTable<Row>
    private var roots: [Node] = []
    private var nodes: [Row.ID: Node] = [:]
    private var columns: [String: OutlineColumn<Row>] = [:]
    private var appliedLayout: ColumnLayout?
    private var appliedSource: OutlineSource<Row>?
    private var appliedSelection: Set<Row.ID> = []
    private var appliedStyle: OutlineStyle?
    private var revealed: OutlineReveal<Row.ID>?
    private var fitted: Int
    private var isUpdating = false
    private var layoutSave: Task<Void, Never>?

    private static var headerRoom: CGFloat { 24 }
    private static var widest: CGFloat { 900 }
    private static var measuredRows: Int { 2_000 }

    init(_ table: OutlineTable<Row>) {
        self.table = table
        fitted = table.fitRequest
        super.init()
        outline.style = .inset
        outline.usesAutomaticRowHeights = false
        outline.allowsColumnReordering = true
        outline.autoresizesOutlineColumn = false
        outline.dataSource = self
        outline.delegate = self
        outline.target = self
        outline.doubleAction = #selector(openClicked)
        outline.menuForCell = { [weak self] index, column in self?.menu(row: index, column: column) }
        outline.openSelected = { [weak self] in self?.open(self?.outline.selectedRow ?? -1) }
        outline.widthChanged = { [weak self] in self?.fill() }
        outline.setDraggingSourceOperationMask(.every, forLocal: true)
        outline.setDraggingSourceOperationMask([], forLocal: false)
        let headerMenu = NSMenu()
        headerMenu.delegate = self
        outline.headerView?.menu = headerMenu
    }

    func finish() {
        if layoutSave != nil, let layout = currentLayout(), layout != table.layout {
            layoutSave?.cancel()
            layoutSave = nil
            let binding = table.$layout
            Task { binding.wrappedValue = layout }
        }
        outline.dataSource = nil
        outline.delegate = nil
    }

    private func menu(row: Int, column: Int) -> NSMenu? {
        guard let node = node(at: row) else { return table.menu(nil) }
        guard let cellMenu = table.cellMenu, outline.tableColumns.indices.contains(column) else { return table.menu(node.row) }
        return cellMenu(node.row, outline.tableColumns[column].identifier.rawValue)
    }

    private func node(at index: Int) -> Node? { index >= 0 ? outline.item(atRow: index) as? Node : nil }


    func show(_ table: OutlineTable<Row>) {
        isUpdating = true
        defer { isUpdating = false }
        self.table = table
        outline.setAccessibilityLabel(table.accessibilityLabel)
        showStyle()
        showColumns()
        fill()
        showRows()
        showSelection()
        showRevealed()
        if table.fitRequest != fitted {
            fitted = table.fitRequest
            fitAll()
        }
    }

    private func showStyle() {
        outline.deleteSelected = table.delete
        guard table.style != appliedStyle else { return }
        if appliedStyle == nil, table.drop != nil { outline.registerForDraggedTypes([.string]) }
        appliedStyle = table.style
        outline.rowHeight = table.style.rowHeight
        outline.usesAlternatingRowBackgroundColors = table.style.alternatesRows
        outline.allowsMultipleSelection = table.style.allowsMultipleSelection
        outline.columnAutoresizingStyle = table.style.autoresizing
        if !table.style.hasBackground { outline.backgroundColor = .clear }
        if let spacing = table.style.columnSpacing { outline.intercellSpacing.width = spacing }
    }

    private func showRows() {
        if let source = table.source { showRows(of: source); return }
        var next: [Row.ID: Node] = [:]
        var isMoved = false
        func node(_ row: Row) -> Node {
            let node = nodes[row.id] ?? Node(row)
            node.row = row
            next[row.id] = node
            return node
        }
        let shown = table.rows.map { row -> Node in
            let parent = node(row)
            let children = table.children(row).map(node)
            if !parent.children.elementsEqual(children, by: ===) {
                if table.expanded.contains(row.id) || parent.children.isEmpty != children.isEmpty { isMoved = true }
                parent.children = children
            }
            return parent
        }
        if !roots.elementsEqual(shown, by: ===) { isMoved = true }
        roots = shown
        nodes = next
        if isMoved { outline.reloadData() } else { refreshCells() }
        for root in roots where table.opens(root.row) {
            let isOpen = table.expanded.contains(root.row.id)
            guard outline.isItemExpanded(root) != isOpen else { continue }
            if isOpen {
                outline.reloadItem(root, reloadChildren: true)
                outline.expandItem(root)
            } else {
                outline.collapseItem(root)
            }
        }
    }

    private func showRows(of source: OutlineSource<Row>) {
        guard source.revision != appliedSource?.revision else {
            outline.enumerateAvailableRowViews { _, index in
                if index < source.count { self.node(at: index)?.row = source.row(index) }
            }
            refreshCells()
            return
        }
        let former = appliedSource
        appliedSource = source
        let visible = outline.visibleRect, top = outline.row(at: NSPoint(x: visible.midX, y: visible.minY + 1))
        let anchor = top > 0 && top < former?.count ?? 0 ? former.map { ($0.row(top).id, outline.rect(ofRow: top).minY) } : nil
        outline.reloadData()
        guard let (id, y) = anchor, let index = source.index(id), index != top, let clip = outline.superview as? NSClipView else { return }
        clip.scroll(to: NSPoint(x: clip.bounds.minX, y: clip.bounds.minY + outline.rect(ofRow: index).minY - y))
        outline.enclosingScrollView?.reflectScrolledClipView(clip)
    }

    private func index(of id: Row.ID) -> Int? {
        if let source = table.source { return source.index(id) }
        return nodes[id].map { outline.row(forItem: $0) }.flatMap { $0 < 0 ? nil : $0 }
    }

    private func refreshCells() {
        let shown = outline.tableColumns.enumerated().filter { !$0.element.isHidden }.compactMap { index, item in
            columns[item.identifier.rawValue].map { (index, $0) }
        }
        outline.enumerateAvailableRowViews { view, index in
            guard let node = self.node(at: index) else { return }
            (view as? OutlineRowView)?.own = self.table.rowBackground(node.row)
            for (number, column) in shown { (view.view(atColumn: number) as? ContentCell)?.content = column.content(node.row) }
        }
    }

    private func showSelection() {
        let indexes = IndexSet(table.selection.compactMap(index(of:)))
        if indexes != outline.selectedRowIndexes {
            if indexes.isEmpty { outline.deselectAll(nil) } else { outline.selectRowIndexes(indexes, byExtendingSelection: false) }
        }
        if table.selection != appliedSelection {
            if let first = indexes.first { outline.scrollRowToVisible(first) }
            if !indexes.isEmpty || table.selection.isEmpty { appliedSelection = table.selection }
        }
    }

    private func showRevealed() {
        guard let reveal = table.reveal, reveal != revealed, let index = index(of: reveal.id) else { return }
        revealed = reveal
        let row = outline.rect(ofRow: index)
        outline.scrollToVisible(row.insetBy(dx: 0, dy: min(0, (row.height - outline.visibleRect.height) / 2)))
    }


    private func showColumns() {
        columns = Dictionary(table.columns.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        if outline.tableColumns.isEmpty {
            for column in table.columns {
                let item = NSTableColumn(identifier: .init(column.id))
                item.minWidth = column.min
                item.maxWidth = column.max
                item.width = column.ideal
                if column.order != nil { item.sortDescriptorPrototype = NSSortDescriptor(key: column.id, ascending: true) }
                if column.isTrailing { item.headerCell.alignment = .right }
                outline.addTableColumn(item)
                if column.isFixed, outline.outlineTableColumn == nil { outline.outlineTableColumn = item }
            }
        }
        for item in outline.tableColumns {
            guard let column = columns[item.identifier.rawValue] else { continue }
            if item.title != column.title {
                item.title = column.title
                item.headerToolTip = column.help ?? ColumnHelp.texts[column.title]
            }
            let isHidden = !isShown(column)
            if item.isHidden != isHidden { item.isHidden = isHidden }
        }
        if table.layout != appliedLayout {
            appliedLayout = table.layout
            for (index, id) in table.layout.arranged(table.columns.map(\.id)).enumerated() {
                let current = outline.column(withIdentifier: .init(id))
                if current >= 0, current != index { outline.moveColumn(current, toColumn: index) }
            }
            for item in outline.tableColumns {
                if let width = table.layout.widths[item.identifier.rawValue] { item.width = Swift.min(item.maxWidth, Swift.max(item.minWidth, width)) }
            }
        }
        let sorted = table.sortOrder.compactMap { order in
            table.columns.first { $0.order?.keyPath == order.keyPath }.map { NSSortDescriptor(key: $0.id, ascending: order.order == .forward) }
        }
        if outline.sortDescriptors != sorted { outline.sortDescriptors = sorted }
    }

    private func fill() {
        let shown = outline.tableColumns.indices.filter { !outline.tableColumns[$0].isHidden }
        guard let room = outline.superview?.frame.width, room > 0, let first = shown.first, let last = shown.last,
              let id = table.style.fillColumn, let item = outline.tableColumn(withIdentifier: .init(id)), !item.isHidden else { return }
        let wasUpdating = isUpdating
        isUpdating = true
        defer { isUpdating = wasUpdating }
        let spare = room - outline.rect(ofColumn: last).maxX - outline.rect(ofColumn: first).minX
        let width = Swift.min(item.maxWidth, Swift.max(item.minWidth, item.width + spare))
        if width != item.width { item.width = width }
    }

    private func isShown(_ column: OutlineColumn<Row>) -> Bool {
        column.isAvailable && (column.isFixed || table.layout.shown[column.id] ?? column.isShownByDefault)
    }

    private func fitAll() {
        outline.columnAutoresizingStyle = .noColumnAutoresizing
        for (index, item) in outline.tableColumns.enumerated() where !item.isHidden { item.width = fittingWidth(ofColumn: index) }
        scheduleLayoutSave()
    }

    private func fittingWidth(ofColumn index: Int) -> CGFloat {
        let item = outline.tableColumns[index]
        guard let column = columns[item.identifier.rawValue] else { return item.width }
        let title = (column.title as NSString).size(withAttributes: [.font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize, weight: .semibold)]).width + Self.headerRoom
        let rows = table.source == nil ? 0..<outline.numberOfRows : Swift.max(0, outline.rows(in: outline.visibleRect).location)..<outline.numberOfRows
        let content = rows.prefix(Self.measuredRows).reduce(CGFloat(0)) { widest, row in
            guard let node = node(at: row) else { return widest }
            let indent = item === outline.outlineTableColumn ? outline.indentationPerLevel * CGFloat(outline.level(forRow: row) + 1) : 0
            return Swift.max(widest, ContentCell.width(of: column.content(node.row)) + indent)
        }
        return Swift.min(item.maxWidth, Self.widest, Swift.max(item.minWidth, title, content.rounded(.up)))
    }

    private func scheduleLayoutSave() {
        layoutSave?.cancel()
        layoutSave = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(300))
            guard !Task.isCancelled else { return }
            self?.saveLayout()
        }
    }

    private func saveLayout() {
        layoutSave?.cancel()
        layoutSave = nil
        if let layout = currentLayout() { save(layout) }
    }

    private func currentLayout() -> ColumnLayout? {
        var layout = table.layout
        layout.order = outline.tableColumns.map(\.identifier.rawValue)
        for item in outline.tableColumns where item.identifier.rawValue != table.style.fillColumn { layout.widths[item.identifier.rawValue] = item.width }
        return layout
    }

    private func save(_ layout: ColumnLayout) {
        guard layout != table.layout else { return }
        appliedLayout = layout
        table.layout = layout
    }


    func outlineView(_ outline: NSOutlineView, numberOfChildrenOfItem item: Any?) -> Int { item == nil ? table.source?.count ?? roots.count : (item as? Node)?.children.count ?? 0 }
    func outlineView(_ outline: NSOutlineView, child index: Int, ofItem item: Any?) -> Any {
        if let node = item as? Node { return node.children[index] }
        return table.source.map { Node($0.row(index)) } ?? roots[index]
    }
    func outlineView(_ outline: NSOutlineView, isItemExpandable item: Any) -> Bool { table.source == nil && (item as? Node).map { table.opens($0.row) } ?? false }

    func outlineView(_ outline: NSOutlineView, sortDescriptorsDidChange old: [NSSortDescriptor]) {
        guard !isUpdating else { return }
        let order = outline.sortDescriptors.prefix(1).compactMap { descriptor -> KeyPathComparator<Row>? in
            guard let key = descriptor.key, var order = columns[key]?.order else { return nil }
            order.order = descriptor.ascending ? .forward : .reverse
            return order
        }
        if !order.isEmpty, order != table.sortOrder { table.sortOrder = order }
    }


    func outlineView(_ outline: NSOutlineView, pasteboardWriterForItem item: Any) -> NSPasteboardWriting? {
        (item as? Node).flatMap { table.drag($0.row) }.map { $0 as NSString }
    }

    func outlineView(_ outline: NSOutlineView, validateDrop info: NSDraggingInfo, proposedItem item: Any?, proposedChildIndex index: Int) -> NSDragOperation {
        guard let drop = table.drop else { return [] }
        guard let node = item as? Node else {
            if index == NSOutlineViewDropOnItemIndex { outline.setDropItem(nil, dropChildIndex: roots.count) }
            return .move
        }
        if drop.accepts(node.row) {
            outline.setDropItem(node, dropChildIndex: NSOutlineViewDropOnItemIndex)
            return .move
        }
        let row = outline.row(forItem: node), point = outline.convert(info.draggingLocation, from: nil)
        outline.setDropItem(nil, dropChildIndex: point.y > outline.rect(ofRow: row).midY ? row + 1 : row)
        return .move
    }

    func outlineView(_ outline: NSOutlineView, acceptDrop info: NSDraggingInfo, item: Any?, childIndex index: Int) -> Bool {
        let texts = info.draggingPasteboard.readObjects(forClasses: [NSString.self])?.compactMap { $0 as? String } ?? []
        guard let drop = table.drop, !texts.isEmpty else { return false }
        if let node = item as? Node { return drop.onto(node.row, texts) }
        drop.between(index < 0 ? roots.count : index, texts)
        return true
    }


    func outlineView(_ outline: NSOutlineView, viewFor item: NSTableColumn?, item row: Any) -> NSView? {
        guard let item, let column = columns[item.identifier.rawValue], let node = row as? Node else { return nil }
        let cell = outline.makeView(withIdentifier: ContentCell.identifier, owner: nil) as? ContentCell ?? newCell()
        cell.content = column.content(node.row)
        return cell
    }

    private func newCell() -> ContentCell {
        let cell = ContentCell()
        cell.identifier = ContentCell.identifier
        cell.perform = { [weak self, weak cell] id in
            guard let self, let cell, let node = self.node(at: self.outline.row(for: cell)) else { return }
            self.table.perform(id, node.row)
        }
        return cell
    }

    func outlineView(_ outline: NSOutlineView, rowViewForItem item: Any) -> NSTableRowView? {
        let view = outline.makeView(withIdentifier: OutlineRowView.identifier, owner: nil) as? OutlineRowView ?? OutlineRowView()
        view.identifier = OutlineRowView.identifier
        view.own = (item as? Node).flatMap { table.rowBackground($0.row) }
        view.needsDisplay = true
        return view
    }

    func outlineViewSelectionDidChange(_ notification: Notification) {
        guard !isUpdating else { return }
        let ids = Set(outline.selectedRowIndexes.compactMap { node(at: $0)?.row.id })
        appliedSelection = ids
        table.selection = ids
    }

    func outlineViewItemDidExpand(_ notification: Notification) { opened(notification, true) }
    func outlineViewItemDidCollapse(_ notification: Notification) { opened(notification, false) }
    private func opened(_ notification: Notification, _ value: Bool) {
        guard let node = notification.userInfo?["NSObject"] as? Node else { return }
        let row = outline.row(forItem: node)
        if row >= 0 { outline.rowView(atRow: row, makeIfNecessary: false)?.needsDisplay = true }
        guard !isUpdating else { return }
        table.setExpanded(node.row.id, value)
    }

    func outlineView(_ outline: NSOutlineView, sizeToFitWidthOfColumn column: Int) -> CGFloat { fittingWidth(ofColumn: column) }
    func outlineViewColumnDidResize(_ notification: Notification) {
        guard !isUpdating else { return }
        scheduleLayoutSave()
        if (notification.userInfo?["NSTableColumn"] as? NSTableColumn)?.identifier.rawValue != table.style.fillColumn { fill() }
    }
    func outlineViewColumnDidMove(_ notification: Notification) { if !isUpdating { scheduleLayoutSave() } }
    func outlineView(_ outline: NSOutlineView, shouldReorderColumn from: Int, toColumn to: Int) -> Bool {
        func isFixed(_ index: Int) -> Bool { outline.tableColumns.indices.contains(index) && columns[outline.tableColumns[index].identifier.rawValue]?.isFixed == true }
        return !isFixed(from) && !isFixed(to)
    }

    @objc private func openClicked() { open(outline.clickedRow) }
    private func open(_ index: Int) {
        guard let node = node(at: index) else { return }
        if let edit = table.edit { startEditing(edit, node.row, at: index) } else { table.open(node.row) }
    }


    private var editor: (field: NSTextField, commit: (String) -> Void)?

    private func startEditing(_ edit: OutlineEdit<Row>, _ row: Row, at index: Int) {
        let column = outline.column(withIdentifier: .init(edit.column))
        guard column >= 0, !outline.tableColumns[column].isHidden else { return }
        endEditing(saving: true)
        outline.scrollColumnToVisible(column)
        let field = NSTextField(string: edit.text(row))
        field.font = .monospacedSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
        field.setAccessibilityLabel(columns[edit.column]?.title)
        field.frame = outline.frameOfCell(atColumn: column, row: index)
        field.delegate = self
        outline.addSubview(field)
        editor = (field, { if $0 != edit.text(row) { _ = edit.commit(row, $0) } })
        outline.window?.makeFirstResponder(field)
    }

    private func endEditing(saving: Bool) {
        guard let (field, commit) = editor else { return }
        editor = nil
        let text = field.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        field.removeFromSuperview()
        if saving { commit(text) }
    }

    func controlTextDidEndEditing(_ notification: Notification) {
        guard editor != nil else { return }
        endEditing(saving: true)
        outline.window?.makeFirstResponder(outline)
    }

    func control(_ control: NSControl, textView: NSTextView, doCommandBy selector: Selector) -> Bool {
        guard selector == #selector(NSResponder.cancelOperation) else { return false }
        endEditing(saving: false)
        outline.window?.makeFirstResponder(outline)
        return true
    }


    func menuNeedsUpdate(_ menu: NSMenu) {
        menu.removeAllItems()
        for item in outline.tableColumns {
            guard let column = columns[item.identifier.rawValue], column.isAvailable, !column.isFixed else { continue }
            let entry = NSMenuItem(title: column.title, action: #selector(toggleColumn), keyEquivalent: "")
            entry.target = self
            entry.representedObject = column.id
            entry.state = isShown(column) ? .on : .off
            menu.addItem(entry)
        }
    }

    @objc private func toggleColumn(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String, let column = columns[id] else { return }
        var layout = table.layout
        layout.shown[id] = !isShown(column)
        table.layout = layout
    }
}
