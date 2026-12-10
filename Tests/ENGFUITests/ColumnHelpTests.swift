import Testing
@testable import ENGFUI

@MainActor
@Suite("Column help")
struct ColumnHelpTests {
    @Test("every monitor column has a description without dashes or dots")
    func complete() {
        let titles = MonitorExport.Column.allCases.filter { $0 != .download && $0 != .upload }.map(\.title) + ["Network Rate"]

        #expect(titles.filter { ColumnHelp.texts[$0] == nil } == [])
        #expect(ColumnHelp.texts.values.filter { $0.contains(where: "\u{2013}\u{2014}\u{00B7}\u{2022}".contains) } == [])
    }
}
