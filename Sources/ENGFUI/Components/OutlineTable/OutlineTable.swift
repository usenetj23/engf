import AppKit
import SwiftUI

struct OutlineColumn<Row> {
    let id: String
    var title: String
    var ideal: CGFloat
    var min: CGFloat = 44
    var max: CGFloat = 2_000
    var isTrailing = false
    var isShownByDefault = true
    var isFixed = false
    var isAvailable = true
    var help: String?
    let order: KeyPathComparator<Row>?
    let content: (Row) -> CellContent
}

struct OutlineStyle: Equatable {
    var rowHeight: CGFloat = 24
    var columnSpacing: CGFloat?
    var alternatesRows = true
    var allowsMultipleSelection = false
    var autoresizing = NSTableView.ColumnAutoresizingStyle.firstColumnOnlyAutoresizingStyle
    var fillColumn: String?
    var hasBackground = true
}

struct OutlineRowBackground: Equatable {
    var fill: NSColor?
    var fillOpacity: CGFloat = 1
    var topRadius: CGFloat = 0
    var bottomRadius: CGFloat = 0
    var stripe: NSColor?
}

struct OutlineReveal<ID: Hashable>: Equatable {
    let id: ID
    let request: Int
}

struct OutlineSource<Row: Identifiable> {
    let count: Int
    let revision: Int
    let row: (Int) -> Row
    let index: (Row.ID) -> Int?
}

struct OutlineDrop<Row> {
    let between: (Int, [String]) -> Void
    let accepts: (Row) -> Bool
    let onto: (Row, [String]) -> Bool
}

struct OutlineEdit<Row> {
    let column: String
    let text: (Row) -> String
    let commit: (Row, String) -> Bool
}

extension Binding {
    func asSet<ID: Hashable & Sendable>() -> Binding<Set<ID>> where Value == ID? {
        Binding<Set<ID>>(get: { wrappedValue.map { [$0] } ?? [] }, set: { wrappedValue = $0.first })
    }
}

struct OutlineTable<Row: Identifiable>: NSViewRepresentable {
    var rows: [Row] = []
    var source: OutlineSource<Row>?
    var children: (Row) -> [Row] = { _ in [] }
    var opens: (Row) -> Bool = { _ in false }
    let columns: [OutlineColumn<Row>]
    var expanded: Set<Row.ID> = []
    var setExpanded: (Row.ID, Bool) -> Void = { _, _ in }
    @Binding var selection: Set<Row.ID>
    @Binding var sortOrder: [KeyPathComparator<Row>]
    @Binding var layout: ColumnLayout
    var fitRequest = 0
    var accessibilityLabel = ""
    var style = OutlineStyle()
    var rowBackground: (Row) -> OutlineRowBackground? = { _ in nil }
    var reveal: OutlineReveal<Row.ID>?
    var drag: (Row) -> String? = { _ in nil }
    var drop: OutlineDrop<Row>?
    var menu: (Row?) -> NSMenu? = { _ in nil }
    var cellMenu: ((Row, String) -> NSMenu?)?
    var open: (Row) -> Void = { _ in }
    var edit: OutlineEdit<Row>?
    var perform: (String, Row) -> Void = { _, _ in }
    var delete: (() -> Void)?

    func makeCoordinator() -> OutlineTableCoordinator<Row> { OutlineTableCoordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = style.hasBackground
        scroll.documentView = context.coordinator.outline
        return scroll
    }

    func updateNSView(_ view: NSScrollView, context: Context) { context.coordinator.show(self) }

    static func dismantleNSView(_ view: NSScrollView, coordinator: OutlineTableCoordinator<Row>) { coordinator.finish() }
}

final class ListOutlineView: NSOutlineView {
    var menuForCell: (_ row: Int, _ column: Int) -> NSMenu? = { _, _ in nil }
    var openSelected: () -> Void = {}
    var deleteSelected: (() -> Void)?
    var widthChanged: () -> Void = {}
    var rowID: (_ row: Int) -> AnyHashable? = { _ in nil }
    private var watchedWidth: CGFloat?

    override func viewDidMoveToSuperview() {
        super.viewDidMoveToSuperview()
        NotificationCenter.default.removeObserver(self, name: NSView.frameDidChangeNotification, object: nil)
        guard let clip = superview as? NSClipView else { return }
        clip.postsFrameChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(clipChanged), name: NSView.frameDidChangeNotification, object: clip)
    }

    @objc private func clipChanged() {
        guard let width = superview?.frame.width, width != watchedWidth else { return }
        watchedWidth = width
        widthChanged()
    }

    override func makeView(withIdentifier identifier: NSUserInterfaceItemIdentifier, owner: Any?) -> NSView? {
        identifier == NSOutlineView.disclosureButtonIdentifier ? nil : super.makeView(withIdentifier: identifier, owner: owner)
    }

    private func opener(at event: NSEvent) -> AnyObject? {
        let point = convert(event.locationInWindow, from: nil), row = row(at: point)
        guard row >= 0, let item = item(atRow: row) as AnyObject?, isExpandable(item) else { return nil }
        let triangle = frameOfOutlineCell(atRow: row)
        return !triangle.isEmpty && (triangle.minX...triangle.maxX).contains(point.x) ? item : nil
    }

    private func toggle(_ item: AnyObject, withChildren: Bool) {
        if isItemExpanded(item) { collapseItem(item, collapseChildren: withChildren) } else { expandItem(item, expandChildren: withChildren) }
    }

    private var pressedOpener: AnyObject?
    private var pressedPlace: (row: Int, id: AnyHashable?) = (-1, nil)
    var isPressedRowThere: Bool { rowID(pressedPlace.row) == pressedPlace.id }
    private var pressed: (cell: ContentCell, action: CellContent.Action)?

    private func action(at event: NSEvent) -> (cell: ContentCell, action: CellContent.Action)? {
        let point = convert(event.locationInWindow, from: nil)
        let row = row(at: point), column = column(at: point)
        guard row >= 0, column >= 0, let cell = view(atColumn: column, row: row, makeIfNecessary: false) as? ContentCell,
              let action = cell.action(at: event.locationInWindow) else { return nil }
        return (cell, action)
    }

    override func mouseDown(with event: NSEvent) {
        let row = row(at: convert(event.locationInWindow, from: nil))
        pressedPlace = (row, rowID(row))
        pressed = action(at: event)
        pressedOpener = pressed == nil ? opener(at: event) : nil
        if pressed == nil, pressedOpener == nil { super.mouseDown(with: event) }
    }

    override func mouseUp(with event: NSEvent) {
        if let item = pressedOpener {
            pressedOpener = nil
            if opener(at: event) === item, isPressedRowThere { toggle(item, withChildren: event.modifierFlags.contains(.option)) }
            return
        }
        guard let pressed else { super.mouseUp(with: event); return }
        self.pressed = nil
        if let released = action(at: event), released.cell === pressed.cell, released.action == pressed.action, isPressedRowThere { pressed.cell.perform(pressed.action.id) }
    }

    override func menu(for event: NSEvent) -> NSMenu? {
        let point = convert(event.locationInWindow, from: nil)
        menu = menuForCell(row(at: point), column(at: point))
        return super.menu(for: event)
    }

    override func keyDown(with event: NSEvent) {
        switch event.charactersIgnoringModifiers {
        case "\r", "\u{3}": if selectedRow >= 0 { openSelected() } else { super.keyDown(with: event) }
        case "\u{7F}", "\u{F728}": if selectedRow >= 0, let deleteSelected { deleteSelected() } else { super.keyDown(with: event) }
        default: super.keyDown(with: event)
        }
    }

    @objc func delete(_ sender: Any?) { if selectedRow >= 0 { deleteSelected?() } }
    override func validateUserInterfaceItem(_ item: any NSValidatedUserInterfaceItem) -> Bool {
        item.action == #selector(delete(_:)) ? deleteSelected != nil && selectedRow >= 0 : super.validateUserInterfaceItem(item)
    }
}

final class OutlineRowView: NSTableRowView {
    static let identifier = NSUserInterfaceItemIdentifier("row")
    private static let inset: CGFloat = 10
    private static let stripeWidth: CGFloat = 3

    override init(frame: NSRect) {
        super.init(frame: frame)
        canDrawSubviewsIntoLayer = true
    }

    @available(*, unavailable) required init?(coder: NSCoder) { nil }

    var own: OutlineRowBackground? { didSet { if own != oldValue { needsDisplay = true } } }

    var isStriped = false { didSet { if isStriped != oldValue { needsDisplay = true } } }

    private static let triangles = [false: "chevron.right", true: "chevron.down"].mapValues { NSImage(systemSymbolName: $0, accessibilityDescription: nil) }
    private static let triangleSize = NSImage.SymbolConfiguration(pointSize: 10, weight: .semibold)

    override func draw(_ dirtyRect: NSRect) {
        super.draw(dirtyRect)
        guard let outline = superview as? NSOutlineView else { return }
        let row = outline.row(for: self)
        guard row >= 0, let item = outline.item(atRow: row), outline.isExpandable(item) else { return }
        let area = convert(outline.frameOfOutlineCell(atRow: row), from: outline)
        let color: NSColor = interiorBackgroundStyle == .emphasized ? .alternateSelectedControlTextColor : .secondaryLabelColor
        guard !area.isEmpty, let image = Self.triangles[outline.isItemExpanded(item)]??.withSymbolConfiguration(Self.triangleSize.applying(.init(paletteColors: [color]))) else { return }
        image.draw(in: NSRect(x: area.midX - image.size.width / 2, y: bounds.midY - image.size.height / 2, width: image.size.width, height: image.size.height),
                   from: .zero, operation: .sourceOver, fraction: 1, respectFlipped: true, hints: nil)
    }


    private var expandable: (outline: NSOutlineView, item: Any)? {
        guard let outline = superview as? NSOutlineView else { return nil }
        let row = outline.row(for: self)
        guard row >= 0, let item = outline.item(atRow: row), outline.isExpandable(item) else { return nil }
        return (outline, item)
    }

    override func isAccessibilityDisclosed() -> Bool { expandable.map { $0.outline.isItemExpanded($0.item) } ?? false }
    override func setAccessibilityDisclosed(_ disclosed: Bool) { setOpen(disclosed) }
    override func isAccessibilityExpanded() -> Bool { isAccessibilityDisclosed() }
    override func setAccessibilityExpanded(_ expanded: Bool) { setOpen(expanded) }

    override func accessibilityDisclosureLevel() -> Int {
        guard let outline = superview as? NSOutlineView else { return 0 }
        return max(0, outline.level(forRow: outline.row(for: self)))
    }

    override func accessibilityCustomActions() -> [NSAccessibilityCustomAction]? {
        guard let open = expandable.map({ $0.outline.isItemExpanded($0.item) }) else { return super.accessibilityCustomActions() }
        return [NSAccessibilityCustomAction(name: open ? tr("Collapse") : tr("Expand")) { [weak self] in
            self?.setOpen(!open)
            return self != nil
        }]
    }

    private func setOpen(_ open: Bool) {
        guard let (outline, item) = expandable, outline.isItemExpanded(item) != open else { return }
        if open { outline.expandItem(item) } else { outline.collapseItem(item) }
    }

    override func drawBackground(in dirtyRect: NSRect) {
        guard let own else {
            super.drawBackground(in: dirtyRect)
            if isStriped, let stripe = NSColor.alternatingContentBackgroundColors.last {
                stripe.setFill()
                bounds.fill()
            }
            return
        }
        let area = bounds.insetBy(dx: Self.inset, dy: 0)
        if let fill = own.fill {
            (own.fillOpacity < 1 ? fill.withAlphaComponent(own.fillOpacity) : fill).setFill()
            let path = CGMutablePath()
            path.move(to: CGPoint(x: area.minX, y: area.midY))
            path.addArc(tangent1End: CGPoint(x: area.minX, y: area.minY), tangent2End: CGPoint(x: area.midX, y: area.minY), radius: own.topRadius)
            path.addArc(tangent1End: CGPoint(x: area.maxX, y: area.minY), tangent2End: CGPoint(x: area.maxX, y: area.midY), radius: own.topRadius)
            path.addArc(tangent1End: CGPoint(x: area.maxX, y: area.maxY), tangent2End: CGPoint(x: area.midX, y: area.maxY), radius: own.bottomRadius)
            path.addArc(tangent1End: CGPoint(x: area.minX, y: area.maxY), tangent2End: CGPoint(x: area.minX, y: area.midY), radius: own.bottomRadius)
            path.closeSubpath()
            NSBezierPath(cgPath: path).fill()
        }
        if let stripe = own.stripe {
            stripe.setFill()
            NSRect(x: area.minX, y: area.minY, width: Self.stripeWidth, height: area.height).fill()
        }
    }
}
