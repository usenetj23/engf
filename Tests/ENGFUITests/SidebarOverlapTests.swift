import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Sidebar overlap") struct SidebarOverlapTests {
    private static func views<T: NSView>(_ type: T.Type, in view: NSView) -> [T] {
        ((view as? T).map { [$0] } ?? []) + view.subviews.flatMap { views(type, in: $0) }
    }

    @Test(arguments: [nil, "Lost contact with the filter extension; reconnecting",
                      "Allow “eNGF” in System Settings › General › Login Items & Extensions › Network Extensions",
                      String(repeating: "Unterbrechungsfreie Filtererweiterung ", count: 8)])
    func theSidebarStaysInsideTheSmallestWindow(problem: String?) throws {
        let model = AppModel.preview
        model.status = .monitoringOnly
        model.filterProblem = problem
        let hosted = SnapshotTests.host(RootView().environment(model), size: CGSize(width: 1100, height: 700), appearance: .aqua)
        let list = try #require(Self.views(NSScrollView.self, in: hosted.view).first {
            $0.documentView is NSTableView && $0.convert($0.bounds, to: nil).minX == 0
        })
        let frame = list.convert(list.bounds, to: nil)
        #expect(abs(frame.maxY - hosted.window.frame.height) <= 1)
        #expect(abs(frame.minY) <= 1)
    }
}
