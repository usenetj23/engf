import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Alerts list") @MainActor struct AlertsTableTests {
    private func finding(_ kind: SecurityAlertKind, entity: String = "203.0.113.7") -> SecurityAlert {
        SecurityAlert(kind: kind, severity: .critical, message: "curl contacted a-long-host-name-for-the-width.example.com, which is on a list",
                      entity: entity, appNames: ["curl"], occurredAt: Date())
    }

    private func outline(in view: NSView) -> NSOutlineView? { (view as? NSOutlineView) ?? view.subviews.lazy.compactMap { outline(in: $0) }.first }

    private func window(_ view: some View, width: CGFloat) -> NSWindow {
        _ = NSApplication.shared
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: width, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = NSHostingView(rootView: view)
        window.layoutIfNeeded()
        return window
    }

    @Test("a finding's details fit the width of an inspector", arguments: [SecurityAlertKind.threatHit, .newHost, .changedWhileClosed])
    func inspectorWidth(kind: SecurityAlertKind) {
        let model = AppModel.preview
        let alert = finding(kind)
        model.securityAlerts = [alert]
        let window = window(AlertInspector(alert: alert).environment(model), width: 340)
        window.orderFront(nil)
        defer { window.orderOut(nil) }
        for _ in 0..<10 { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) }
        #expect(window.frame.width <= 340)
    }

    @Test("a finding of several lines takes one line in the list")
    func severalLines() {
        let one = ContentCell.width(of: .text("Attack chain 20:02 Beaconing"))
        #expect(ContentCell.line("Attack chain\n20:02 Beaconing") == "Attack chain 20:02 Beaconing")
        #expect(ContentCell.width(of: .text("Attack chain\n20:02 Beaconing")) == one)
    }

    @Test("the first finding is selected, also when the feed fills after the screen opened")
    func lateFeed() throws {
        let model = AppModel.preview
        let window = window(NavigationStack { AlertsScreen() }.environment(model), width: 1_200)
        func settle() { for _ in 0..<10 { RunLoop.current.run(until: Date().addingTimeInterval(0.02)) } }
        settle()
        model.securityAlerts = [finding(.threatHit)]
        settle()
        let content = try #require(window.contentView)
        #expect(try #require(outline(in: content)).selectedRow == 0)
    }

    @Test("the block button denies the host and then shows it as blocked")
    func block() throws {
        let model = AppModel.preview
        let host = finding(.threatHit), noHost = finding(.changedWhileClosed, entity: "app:x")
        model.securityAlerts = [host, noHost]
        func content(_ row: Int) throws -> CellContent {
            let window = window(AlertsTable(alerts: model.securityAlerts, now: Date(), selection: .constant(nil), showInspector: {}).environment(model), width: 1_000)
            let content = try #require(window.contentView)
            let outline = try #require(outline(in: content))
            return try #require(outline.view(atColumn: outline.column(withIdentifier: .init("block")), row: row, makeIfNecessary: true) as? ContentCell).content
        }

        #expect(try content(0).parts.compactMap(\.action).map(\.label) == ["Block 203.0.113.7"])
        #expect(try content(1) == CellContent())

        model.blockSecurityAlert(host)

        #expect(try content(0).label == "Blocked")
        #expect(try content(0).parts.allSatisfy { $0.action == nil })
    }
}
