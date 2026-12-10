import AppKit
import ENGFCore

struct PrintableTable {
    var title: String
    var headers: [String]
    var rows: [[String]]

    var csv: String { CSV.line(headers) + rows.map(CSV.line).joined() }

    static func print(_ tables: [PrintableTable]) {
        let info = NSPrintInfo.shared.copy() as? NSPrintInfo ?? NSPrintInfo()
        info.orientation = .landscape
        info.horizontalPagination = .fit
        info.verticalPagination = .automatic
        info.isVerticallyCentered = false
        for side in [\NSPrintInfo.leftMargin, \.rightMargin, \.topMargin, \.bottomMargin] { info[keyPath: side] = 28 }
        let width = info.paperSize.width - info.leftMargin - info.rightMargin
        let view = NSTextView(frame: NSRect(x: 0, y: 0, width: width, height: 100))
        view.textStorage?.setAttributedString(text(of: tables))
        view.sizeToFit()
        NSPrintOperation(view: view, printInfo: info).run()
    }

    private static func text(of tables: [PrintableTable]) -> NSAttributedString {
        let result = NSMutableAttributedString()
        for table in tables where !table.headers.isEmpty {
            result.append(NSAttributedString(string: table.title + "\n", attributes: [.font: NSFont.boldSystemFont(ofSize: 13),
                                                                                      .foregroundColor: NSColor.black]))
            let grid = NSTextTable()
            grid.numberOfColumns = table.headers.count
            grid.setContentWidth(100, type: .percentageValueType)
            for (rowIndex, row) in ([table.headers] + table.rows).enumerated() {
                for (column, value) in row.enumerated() {
                    let cell = NSTextTableBlock(table: grid, startingRow: rowIndex, rowSpan: 1, startingColumn: column, columnSpan: 1)
                    cell.setWidth(2, type: .absoluteValueType, for: .padding)
                    let style = NSMutableParagraphStyle()
                    style.textBlocks = [cell]
                    let font = rowIndex == 0 ? NSFont.boldSystemFont(ofSize: 8) : NSFont.systemFont(ofSize: 8)
                    let line = value.components(separatedBy: .newlines).joined(separator: " ")
                    result.append(NSAttributedString(string: line + "\n", attributes: [.font: font, .paragraphStyle: style,
                                                                                       .foregroundColor: NSColor.black]))
                }
            }
            result.append(NSAttributedString(string: "\n"))
        }
        return result
    }
}
