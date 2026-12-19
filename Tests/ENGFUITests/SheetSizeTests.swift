import Testing
import SwiftUI
import AppKit
@testable import ENGFUI

@MainActor struct SheetSizeTests {
    private func form(rows: Int) -> some View {
        Form { ForEach(0..<rows, id: \.self) { Toggle("Row \($0)", isOn: .constant(true)) } }.formStyle(.grouped)
    }

    private func fitting(_ view: some View) -> CGSize { NSHostingView(rootView: view).fittingSize }

    @Test func aShortFormSheetIsAsTallAsItsRows() {
        let three = fitting(form(rows: 3).sheetFrame(width: Theme.Sheet.medium))
        let six = fitting(form(rows: 6).sheetFrame(width: Theme.Sheet.medium))
        #expect(three.width == Theme.Sheet.medium)
        #expect(three.height < six.height)
        #expect(six.height < Theme.Sheet.maxHeight)
    }

    @Test func aLongFormSheetStopsAtTheMaximumAndScrolls() {
        let size = fitting(form(rows: 60).sheetFrame(width: Theme.Sheet.compact))
        #expect(size == CGSize(width: Theme.Sheet.compact, height: Theme.Sheet.maxHeight))
    }

    @Test func aListSheetOpensAtItsIdealHeightAndCanBeResized() {
        let list = List(0..<200, id: \.self) { Text("\($0)") }.listSheetFrame(width: Theme.Sheet.wide, idealHeight: 520)
        let host = NSHostingController(rootView: list)
        #expect(host.sizeThatFits(in: CGSize(width: Theme.Sheet.wide, height: 520)).height == 520)
        #expect(host.sizeThatFits(in: CGSize(width: 900, height: 900)) == CGSize(width: 900, height: 900))
        #expect(host.sizeThatFits(in: CGSize(width: 10, height: 10)) == CGSize(width: Theme.Sheet.wide, height: Theme.Sheet.listMinHeight))
    }
}
