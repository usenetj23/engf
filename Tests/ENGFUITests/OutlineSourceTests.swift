import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Outline table, rows on demand") @MainActor struct OutlineSourceTests {
    struct Item: Identifiable { let id: Int; var text: String }

    @MainActor final class Host {
        var ids: [Int] = []
        var revision = 0
        var suffix = ""
        var selection: Int?
        var made = 0
        var menus: [String] = []

        var table: OutlineTable<Item> {
            let ids = ids, suffix = suffix
            return OutlineTable(source: OutlineSource(count: ids.count, revision: revision, row: { self.made += 1; return Item(id: ids[$0], text: "\(ids[$0])\(suffix)") }, index: ids.firstIndex(of:)),
                                columns: [OutlineColumn(id: "name", title: "Name", ideal: 200, order: KeyPathComparator(\.id)) { .text($0.text) },
                                          OutlineColumn(id: "other", title: "Other", ideal: 200, order: nil) { .text($0.text) }],
                                selection: Binding(get: { self.selection }, set: { self.selection = $0 }).asSet(), sortOrder: .constant([]), layout: .constant(ColumnLayout()),
                                style: OutlineStyle(autoresizing: .noColumnAutoresizing, fillColumn: "other"),
                                cellMenu: { row, column in self.menus.append("\(row.id) \(column)"); return NSMenu() })
        }
    }

    private func shown(_ host: Host) -> (OutlineTableCoordinator<Item>, NSWindow) {
        _ = NSApplication.shared
        let coordinator = OutlineTableCoordinator(host.table)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 600, height: 300), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.scrollerStyle = .legacy
        scroll.autohidesScrollers = true
        scroll.documentView = coordinator.outline
        window.contentView = scroll
        coordinator.show(host.table)
        window.layoutIfNeeded()
        return (coordinator, window)
    }

    private func text(_ outline: NSOutlineView, _ row: Int) -> String? {
        (outline.view(atColumn: 0, row: row, makeIfNecessary: true) as? ContentCell)?.content.spoken
    }

    @Test("a long list makes only the rows on screen")
    func lazy() {
        let host = Host()
        host.ids = Array(0..<200_000)
        let (table, window) = shown(host)
        #expect(table.outline.numberOfRows == 200_000)
        #expect(host.made < 500)
        #expect(text(table.outline, 150_000) == "150000")
        withExtendedLifetime(window) {}
    }

    @Test("after any change the rows are those of a reload, and their views stay")
    func keepsViews() {
        let host = Host()
        host.ids = Array(0..<200)
        let (table, window) = shown(host), outline = table.outline
        var numbers = LiveUpdateTests.Generator(state: 11), next = 1_000
        func views() -> Set<ObjectIdentifier> { Set((0..<5).compactMap { outline.rowView(atRow: $0, makeIfNecessary: true).map(ObjectIdentifier.init) }) }
        let before = views()
        host.ids.insert(next, at: 0)
        host.revision += 1
        table.show(host.table)
        window.layoutIfNeeded()
        #expect(before.count == 5 && views() == before)
        for round in 0..<300 {
            switch Int.random(in: 0..<6, using: &numbers) {
            case 0, 1: for _ in 0..<Int.random(in: 1...9, using: &numbers) { next += 1; host.ids.insert(next, at: 0) }
            case 2: host.ids.removeLast(min(host.ids.count, Int.random(in: 1...20, using: &numbers)))
            case 3: host.ids.shuffle(using: &numbers)
            case 4: host.ids = round % 60 == 0 ? [] : Array(host.ids.reversed())
            default: host.selection = host.ids.randomElement(using: &numbers)
            }
            host.suffix = " \(round)"
            host.revision += 1
            table.show(host.table)
            window.layoutIfNeeded()
            #expect(outline.numberOfRows == host.ids.count)
            #expect((0..<host.ids.count).allSatisfy { text(outline, $0) == "\(host.ids[$0]) \(round)" }, "round \(round)")
            #expect(outline.selectedRow == host.selection.flatMap(host.ids.firstIndex(of:)) ?? -1)
        }
        withExtendedLifetime(window) {}
    }

    @Test("rows added above leave what is being read in place, and the selection with its row")
    func anchor() throws {
        let host = Host()
        host.ids = Array((0..<1_000).reversed())
        host.selection = 900
        let (table, window) = shown(host)
        let clip = try #require(table.outline.superview as? NSClipView)
        clip.scroll(to: NSPoint(x: 0, y: table.outline.rect(ofRow: 300).minY + 5))
        let before = table.outline.row(at: NSPoint(x: 50, y: clip.bounds.minY + 1))
        let id = host.ids[before], offset = clip.bounds.minY - table.outline.rect(ofRow: before).minY

        host.ids = Array((0..<1_040).reversed())
        host.revision += 1
        table.show(host.table)

        let after = table.outline.row(at: NSPoint(x: 50, y: clip.bounds.minY + 1))
        #expect(host.ids[after] == id)
        #expect(clip.bounds.minY - table.outline.rect(ofRow: after).minY == offset)
        #expect(host.selection == 900 && table.outline.selectedRow == host.ids.firstIndex(of: 900))
        withExtendedLifetime(window) {}
    }

    @Test("a list that gets much shorter keeps the row that is read in place")
    func anchorOfAShorterList() throws {
        let host = Host()
        host.ids = Array(0..<700)
        let (table, window) = shown(host)
        let clip = try #require(table.outline.superview as? NSClipView)
        clip.scroll(to: NSPoint(x: 0, y: table.outline.rect(ofRow: 600).minY + 5))
        let id = host.ids[table.outline.row(at: NSPoint(x: 50, y: clip.bounds.minY + 1))]
        host.ids = Array(350..<650)
        host.revision += 1
        table.show(host.table)
        #expect(host.ids[table.outline.row(at: NSPoint(x: 50, y: clip.bounds.minY + 1))] == id)
        withExtendedLifetime(window) {}
    }

    @Test("places nobody has seen come and go at the end of a long list without making its rows")
    func unseenPlaces() {
        let host = Host()
        host.ids = Array(0..<200_000)
        let (table, window) = shown(host)
        host.made = 0
        for count in [199_990, 199_600, 199_999, 200_300] {
            host.ids = Array(0..<count)
            host.revision += 1
            table.show(host.table)
            window.layoutIfNeeded()
            #expect(table.outline.numberOfRows == count && text(table.outline, 0) == "0")
        }
        #expect(host.made < 1_000)
        withExtendedLifetime(window) {}
    }

    @Test("at the top new rows come into view")
    func top() throws {
        let host = Host()
        host.ids = Array((0..<1_000).reversed())
        let (table, window) = shown(host)
        let clip = try #require(table.outline.superview as? NSClipView), start = clip.bounds.minY
        host.ids.insert(1_000, at: 0)
        host.revision += 1
        table.show(host.table)
        #expect(clip.bounds.minY == start && text(table.outline, 0) == "1000")
        withExtendedLifetime(window) {}
    }

    @Test("the same revision reads only the rows on screen again, in their views")
    func refresh() {
        let host = Host()
        host.ids = Array(0..<10_000)
        let (table, window) = shown(host)
        let cell = table.outline.view(atColumn: 0, row: 1, makeIfNecessary: true)
        host.suffix = " changed"
        host.made = 0
        table.show(host.table)
        #expect(text(table.outline, 1) == "1 changed")
        #expect(table.outline.view(atColumn: 0, row: 1, makeIfNecessary: false) === cell)
        #expect(host.made < 200)
        withExtendedLifetime(window) {}
    }

    @Test("rows that need a scroll bar leave no need to scroll sideways")
    func scrollBar() throws {
        let host = Host()
        let (table, window) = shown(host)
        host.ids = Array(0..<1_000)
        host.revision += 1
        table.show(host.table)
        window.layoutIfNeeded()
        let clip = try #require(table.outline.superview as? NSClipView)
        #expect(table.outline.frame.width <= clip.bounds.width)
        withExtendedLifetime(window) {}
    }

    @Test("the menu is asked for by cell")
    func cellMenu() throws {
        let host = Host()
        host.ids = [7, 8]
        let (table, window) = shown(host)
        _ = table.outline.menuForCell(1, 1)
        #expect(host.menus == ["8 other"])
        withExtendedLifetime(window) {}
    }
}

@Suite("Connection log list") @MainActor struct LogListTests {
    private func entry(_ host: String, _ port: Int, at: Date) -> LogEntry {
        LogEntry(at: at, appID: "a", appName: "App", action: .allow, host: host, ip: "192.0.2.1", port: UInt16(port), transport: .tcp, direction: .outgoing,
                 interface: "en0", country: "PL", reason: "test", pid: 1, localPort: 1, ruleID: nil, bundleID: "a", path: "/a", signature: "", userID: nil)
    }

    @Test("lists the whole log in the order chosen, follows it, and survives its removal")
    func list() async throws {
        let store = try Store(location: .memory), model = AppModel(store: store), now = Date()
        try await store.append(log: (0..<2_500).map { entry("h\($0 % 7).example.com", 1 + $0 % 400, at: now.addingTimeInterval(Double($0) - 3_000)) })
        let list = LogList()
        let all = (since: Date.distantPast, until: Date.distantFuture)

        try await list.show(LogQuery(), interval: all, order: .time, ascending: false, from: model)
        #expect(list.count == 2_500)
        let newest = list.source.row(0)
        #expect(newest.entry?.port == 100)
        let revision = list.source.revision

        try await list.show(LogQuery(), interval: all, order: .time, ascending: false, from: model)
        #expect(list.source.revision == revision)

        try await store.append(log: [entry("new.example.com", 9, at: now)])
        try await list.show(LogQuery(), interval: all, order: .time, ascending: false, from: model)
        #expect(list.count == 2_501 && list.source.index(newest.id) == 1)

        try await list.show(LogQuery(), interval: all, order: .port, ascending: true, from: model)
        let ports = list.entries(.max).map(\.port)
        #expect(ports.count == 2_501 && ports == ports.sorted())

        let file = FileManager.default.temporaryDirectory.appending(path: "log-\(UUID()).csv")
        defer { try? FileManager.default.removeItem(at: file) }
        try await list.writeCSV(to: file)
        #expect(try String(contentsOf: file, encoding: .utf8) == LogEntry.csv(list.entries(.max)))

        try await store.clearHistory()
        try await list.show(LogQuery(), interval: all, order: .time, ascending: false, from: model)
        #expect(list.count == 0 && list.entry(newest.id) == nil)
    }

    @Test("every sorted column names its own order")
    func orders() {
        for order in LogIndex.Order.allCases {
            let (found, ascending) = LogRow.order(of: [LogRow.comparator(order)])
            #expect(found == order && ascending)
        }
        #expect(LogRow.order(of: []) == (.time, false))
    }

    @Test("every column that can be filtered names a field")
    func fields() {
        let columns = LogColumns(model: .preview).all
        #expect(Set(columns.map(\.id)).count == columns.count)
        #expect(columns.compactMap { LogColumns.field(of: $0.id) }.count >= 8)
    }
}
