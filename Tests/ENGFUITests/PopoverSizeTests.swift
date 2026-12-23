import Testing
import SwiftUI
import AppKit
@testable import ENGFUI

@MainActor struct PopoverSizeTests {
    private func fitting(_ view: some View) -> CGSize { NSHostingView(rootView: view).fittingSize }

    private func rows(_ count: Int) -> some View {
        ScrollView { VStack(spacing: Theme.Spacing.s) { ForEach(0..<count, id: \.self) { Text("Server \($0)") } }.padding(Theme.Spacing.m) }
    }

    @Test func aShortListPopoverIsAsTallAsItsRows() {
        let two = fitting(rows(2).popoverFrame(width: 420, maxHeight: 300))
        let five = fitting(rows(5).popoverFrame(width: 420, maxHeight: 300))
        #expect(two.width == 420)
        #expect(two.height > 0 && two.height < five.height)
        #expect(five.height < 300)
    }

    @Test func aLongPopoverStopsAtItsMaximum() {
        #expect(fitting(rows(80).popoverFrame(width: 420, maxHeight: 300)) == CGSize(width: 420, height: 300))
        let form = Form { ForEach(0..<60, id: \.self) { Toggle("Row \($0)", isOn: .constant(true)) } }.formStyle(.grouped)
        #expect(fitting(form.popoverFrame(width: 380)) == CGSize(width: 380, height: Theme.Popover.maxHeight))
    }

    @Test func aShortFormPopoverLeavesNoEmptySpace() {
        let form = Form { Toggle("One", isOn: .constant(true)); Toggle("Two", isOn: .constant(false)) }.formStyle(.grouped)
        let size = fitting(form.popoverFrame(width: 380))
        #expect(size.width == 380)
        #expect(size.height > 0 && size.height < Theme.Popover.maxHeight)
    }
}
