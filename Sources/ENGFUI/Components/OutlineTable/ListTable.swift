import AppKit
import SwiftUI
import ENGFCore

struct ListTable<Row: Identifiable, Menu: View>: View where Row.ID: Sendable {
    @Environment(AppModel.self) private var model: AppModel?
    private let rows: [Row]
    private let columns: [OutlineColumn<Row>]
    private let label: String
    private let style: OutlineStyle
    private let givenSelection: Binding<Set<Row.ID>>?
    private let menu: (Set<Row.ID>) -> Menu
    private let drag: (Row) -> String?
    private let edit: OutlineEdit<Row>?
    private let delete: (() -> Void)?
    private let perform: (String, Row) -> Void
    private let open: (Row) -> Void
    private let formerColumns: String?
    @AppStorage private var storedColumns: Data
    @State private var sortOrder: [KeyPathComparator<Row>]
    @State private var ownSelection: Set<Row.ID> = []

    init(_ rows: [Row], name: String, label: String, columns: [OutlineColumn<Row>], fill: String? = nil, sortedBy: KeyPathComparator<Row>? = nil,
         selection: Binding<Set<Row.ID>>? = nil, allowsMultipleSelection: Bool = false, rowHeight: CGFloat = 24, hasBackground: Bool = true,
         formerColumns: String? = nil, drag: @escaping (Row) -> String? = { _ in nil }, edit: OutlineEdit<Row>? = nil, delete: (() -> Void)? = nil,
         perform: @escaping (String, Row) -> Void = { _, _ in }, open: @escaping (Row) -> Void = { _ in },
         @ViewBuilder menu: @escaping (Set<Row.ID>) -> Menu) {
        self.rows = rows
        self.columns = columns
        self.label = label
        style = OutlineStyle(rowHeight: rowHeight, allowsMultipleSelection: allowsMultipleSelection,
                             autoresizing: fill == nil ? .firstColumnOnlyAutoresizingStyle : .noColumnAutoresizing, fillColumn: fill, hasBackground: hasBackground)
        givenSelection = selection
        self.menu = menu
        self.drag = drag
        self.edit = edit
        self.delete = delete
        self.perform = perform
        self.open = open
        self.formerColumns = formerColumns
        _storedColumns = AppStorage(wrappedValue: Data(), "engf.\(name).columnLayout")
        _sortOrder = State(initialValue: sortedBy.map { [$0] } ?? [])
    }

    var body: some View {
        let selection = givenSelection ?? $ownSelection
        OutlineTable(rows: sortOrder.isEmpty ? rows : rows.sorted(using: sortOrder), columns: columns, selection: selection, sortOrder: $sortOrder,
                     layout: $storedColumns.columnLayout(former: formerColumns), accessibilityLabel: label, style: style, drag: drag,
                     menu: { row in
                         guard Menu.self != EmptyView.self, let row else { return nil }
                         let chosen = selection.wrappedValue
                         return NSHostingMenu(rootView: menu(chosen.contains(row.id) ? chosen : [row.id]).environment(model))
                     },
                     open: open, edit: edit, perform: perform, delete: delete)
    }
}

extension ListTable where Menu == EmptyView {
    init(_ rows: [Row], name: String, label: String, columns: [OutlineColumn<Row>], fill: String? = nil, sortedBy: KeyPathComparator<Row>? = nil,
         selection: Binding<Set<Row.ID>>? = nil, perform: @escaping (String, Row) -> Void = { _, _ in }) {
        self.init(rows, name: name, label: label, columns: columns, fill: fill, sortedBy: sortedBy, selection: selection, perform: perform, menu: { _ in EmptyView() })
    }
}

enum CellMenu {
    static func show(_ menu: some View, _ model: AppModel) {
        NSHostingMenu(rootView: menu.environment(model)).popUp(positioning: nil, at: NSEvent.mouseLocation, in: nil)
    }
}

struct TextListTable: View {
    private struct Line: Identifiable {
        let id: Int
        let text: String
        let kind: UInt8
    }

    let texts: TextList
    var version = 0
    let filter: String
    @Binding var count: Int
    var kindTitle: ((UInt8) -> String)?

    private struct Request: Hashable { let version: Int, needle: String }

    @State private var found: [UInt32] = []
    @State private var listed: TextList?
    @State private var revision = 0
    @State private var selection: Set<Int> = []

    var body: some View {
        let found = found, listed = listed ?? texts
        OutlineTable(source: OutlineSource(count: found.count, revision: revision, row: { row in
            let place = Int(found[row]), entry = listed[place]
            return Line(id: place, text: entry?.text ?? "", kind: entry?.kind ?? 0)
        }, index: { id in
            let place = found.partitioningIndex { $0 >= id }
            return place < found.count && found[place] == id ? place : nil
        }), columns: columns, selection: $selection, sortOrder: .constant([]), layout: .constant(ColumnLayout()), accessibilityLabel: tr("Entries"),
                     style: OutlineStyle(allowsMultipleSelection: true, autoresizing: .noColumnAutoresizing, fillColumn: "entry"),
                     menu: { row in row.map { row in NSHostingMenu(rootView: Button(tr("Copy"), systemImage: "doc.on.doc") { copy(row.id, from: listed) }) } })
            .task(id: Request(version: version, needle: filter.trimmingCharacters(in: .whitespaces).lowercased())) { await search() }
            .overlay {
                if found.isEmpty, revision > 0 {
                    if listed.count == 0 { ContentUnavailableView(tr("No Entries"), systemImage: "list.bullet.rectangle") }
                    else { ContentUnavailableView.search(text: filter) }
                }
            }
    }

    private var columns: [OutlineColumn<Line>] {
        [OutlineColumn(id: "entry", title: tr("Entry"), ideal: 300, min: 160, order: nil) { CellContent(parts: [.text($0.text, font: .monospaced)], truncatesMiddle: true, help: $0.text) },
         OutlineColumn(id: "kind", title: tr("Kind"), ideal: 150, min: 80, isAvailable: kindTitle != nil, order: nil) { line in
             CellContent(parts: kindTitle.map { [.tag($0(line.kind), color: .secondaryLabelColor)] } ?? [])
         }]
    }

    private func search() async {
        let texts = texts, needle = filter.trimmingCharacters(in: .whitespaces).lowercased()
        let result = await Task.detached(priority: .userInitiated) { texts.select(needle) }.value
        guard !Task.isCancelled else { return }
        (found, listed) = (result, texts)
        revision += 1
        count = result.count
    }

    private func copy(_ row: Int, from texts: TextList) {
        let chosen = selection.contains(row) ? selection.sorted() : [row]
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(chosen.compactMap { texts[$0]?.text }.joined(separator: "\n"), forType: .string)
    }
}

private extension Array {
    func partitioningIndex(where belongs: (Element) -> Bool) -> Int {
        var low = 0, high = count
        while low < high {
            let middle = (low + high) / 2
            if belongs(self[middle]) { high = middle } else { low = middle + 1 }
        }
        return low
    }
}
