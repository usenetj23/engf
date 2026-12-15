import AppKit
import SwiftUI

enum ColumnFit {
    typealias Content = (texts: [String], extra: CGFloat)

    private static let padding: CGFloat = 14
    private static let indicator: CGFloat = 24
    private static let widest: CGFloat = 900
    private static let grip: CGFloat = 6

    static func width(texts: [String], title: String, extra: CGFloat) -> CGFloat {
        let font = NSFont.systemFont(ofSize: NSFont.systemFontSize, weight: .semibold)
        func measure(_ text: String) -> CGFloat { (text as NSString).size(withAttributes: [.font: font]).width.rounded(.up) }
        let content = texts.reduce(0) { max($0, measure($1)) }
        return min(widest, max(content + padding, measure(title) + indicator) + extra)
    }

    fileprivate static func handle(_ event: NSEvent, in area: NSView, content: (String) -> Content?) -> Bool {
        guard event.clickCount == 2, let window = area.window, event.window === window,
              let frame = window.contentView?.superview,
              let header = frame.hitTest(event.locationInWindow) as? NSTableHeaderView,
              let table = header.tableView,
              area.convert(area.bounds, to: nil).contains(event.locationInWindow) else { return false }
        let x = header.convert(event.locationInWindow, from: nil).x
        guard let index = table.tableColumns.indices.first(where: {
            !table.tableColumns[$0].isHidden && abs(header.headerRect(ofColumn: $0).maxX - x) <= grip
        }) else { return false }
        return fit(table.tableColumns[index], of: table, content: content)
    }

    @discardableResult
    fileprivate static func fit(_ column: NSTableColumn, of table: NSTableView, content: (String) -> Content?) -> Bool {
        guard let listed = content(column.title) else { return false }
        table.columnAutoresizingStyle = .noColumnAutoresizing
        column.width = max(column.minWidth, min(column.maxWidth, width(texts: listed.texts, title: column.title, extra: listed.extra)))
        return true
    }

    fileprivate static func table(behind area: NSView) -> NSTableView? {
        guard let root = area.window?.contentView else { return nil }
        let frame = area.convert(area.bounds, to: nil)
        let centre = NSPoint(x: frame.midX, y: frame.midY)
        func search(_ view: NSView) -> NSTableView? {
            if let table = view as? NSTableView, let scroll = table.enclosingScrollView,
               scroll.convert(scroll.bounds, to: nil).contains(centre) { return table }
            return view.subviews.lazy.compactMap(search).first
        }
        return search(root)
    }
}

private struct ColumnFitArea: NSViewRepresentable {
    let fitAll: Int
    let help: [String: String]
    let content: (String) -> ColumnFit.Content?

    final class Area: NSView {
        var content: (String) -> ColumnFit.Content? = { _ in nil }
        var help: [String: String] = [:]
        var fitted = 0
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
                guard let self else { return event }
                return ColumnFit.handle(event, in: self, content: self.content) ? nil : event
            }
            describe()
        }

        func describe(fitting request: Int? = nil) {
            DispatchQueue.main.async { [weak self] in
                guard let self, let table = ColumnFit.table(behind: self) else { return }
                for column in table.tableColumns { column.headerToolTip = help[column.title] ?? ColumnHelp.texts[column.title] }
                guard let request, request != fitted else { return }
                fitted = request
                for column in table.tableColumns where !column.isHidden { ColumnFit.fit(column, of: table, content: content) }
            }
        }

        override func hitTest(_ point: NSPoint) -> NSView? { nil }
    }

    func makeNSView(context: Context) -> Area {
        let view = Area()
        view.fitted = fitAll
        view.help = help
        view.content = content
        return view
    }

    func updateNSView(_ view: Area, context: Context) {
        view.content = content
        view.help = help
        view.describe(fitting: fitAll)
    }
}

extension View {
    func fitsColumns(all fitAll: Int = 0, help: [String: String] = [:],
                     _ content: @escaping (String) -> ColumnFit.Content?) -> some View {
        background(ColumnFitArea(fitAll: fitAll, help: help, content: content))
    }
}
