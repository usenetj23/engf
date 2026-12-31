import AppKit
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Sheet snapshots") struct SheetSnapshotTests {
    struct Case {
        let name: String
        let width: CGFloat
        let view: AnyView
        let label: String
    }

    static func cases() -> [Case] {
        let model = T.model()
        guard let group = model.defaultGroup?.id else { return [] }
        let rules = [
            Rule(action: .allow, condition: RuleCondition(app: .app(AppRef(name: T.slack.name, bundleID: T.slack.bundleID)), server: .domain("chat.example")), groupID: group),
            Rule(action: .deny, condition: RuleCondition(server: .domain("tracker.example")), groupID: group),
        ]
        let ids = rules.compactMap { model.addRule($0)?.id }
        let file = #"{"name":"Feed","rules":[{"action":"deny","process":"/usr/bin/curl","remote-domains":"tracker.example"},{"action":"allow","remote":"any"}]}"#
        guard let content = try? BlocklistDownload.readRuleGroup(Data(file.utf8)), let url = URL(string: "https://rules.example/a.lsrules") else { return [] }
        let preview = RuleGroupPreview(url: url, content: content, validators: .init(),
                                       added: content.conditions.map { Rule(action: .deny, condition: $0, groupID: group) },
                                       removed: 0, dropped: 0, entries: [], entriesBefore: 0, isShrunken: false, leftOut: 7)
        return [
            Case(name: "new-capture", width: Theme.Sheet.medium, view: AnyView(NewCaptureSheet(spec: CaptureSpec()) { _ in }.environment(model)), label: "All Interfaces"),
            Case(name: "virustotal", width: Theme.Sheet.medium, view: AnyView(VirusTotalSheet().environment(model)), label: "Check at VirusTotal"),
            Case(name: "rule-simulator", width: Theme.Sheet.medium, view: AnyView(RuleSimulatorSheet().environment(model)), label: "Test a Connection"),
            Case(name: "bulk-edit", width: Theme.Sheet.compact, view: AnyView(BulkEditSheet(ids: ids).environment(model)), label: "Unchanged"),
            Case(name: "blocklist-subscribe", width: Theme.Sheet.medium, view: AnyView(BlocklistSubscribeSheet(onSubscribed: { _ in }).environment(model)),
                 label: "Popular Lists"),
            Case(name: "rule-group-subscribe", width: Theme.Sheet.medium, view: AnyView(RuleGroupSubscribeSheet(group: nil, preview: preview).environment(model)),
                 label: "Not Taken"),
        ]
    }

    @Test func sheetsHaveTheirWidthAndFitTheMaximumHeight() {
        let cases = Self.cases()
        #expect(cases.count == 6)
        for sheet in cases {
            let size = NSHostingView(rootView: sheet.view).fittingSize
            #expect(size.width == sheet.width, "\(sheet.name): \(size.width) wide")
            #expect(size.height > 0 && size.height <= Theme.Sheet.maxHeight, "\(sheet.name): \(size.height) high")
        }
    }

    @Test func sheetsAreDrawnAndShowTheirWords() throws {
        let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"].map { URL(fileURLWithPath: $0) }
        if let dir { try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true) }
        let cases = Self.cases()
        let schemes: [(NSAppearance.Name, String)] = dir == nil ? [(.aqua, "light")] : [(.aqua, "light"), (.darkAqua, "dark")]
        for (scheme, appearance) in schemes {
            for sheet in cases {
                let size = NSHostingView(rootView: sheet.view).fittingSize
                let hosted = SnapshotTests.host(sheet.view, size: size, appearance: scheme, style: .borderless)
                let picture = try #require(SnapshotTests.picture(of: hosted))
                SnapshotCheck.expectDrawn(picture, size: size, name: sheet.name)
                if let read = SnapshotCheck.reads(sheet.label, in: picture) {
                    #expect(read.found, "\(sheet.name): no \"\(sheet.label)\" in \(read.lines)")
                }
                if let dir {
                    try picture.representation(using: .png, properties: [:])?.write(to: dir.appendingPathComponent("sheet-\(sheet.name)-\(appearance).png"))
                }
            }
        }
    }

    @Test func aMisreadLabelIsTakenAndAnotherTextIsNot() {
        #expect(SnapshotCheck.isMisread("Uneknged", of: "Unchanged"))
        #expect(SnapshotCheck.isMisread("All Interface5", of: "All Interfaces"))
        #expect(SnapshotCheck.isMisread("Test a Connectlon", of: "Test a Connection"))
        for other in ["Ewbled", "Action", "Include helpers", "Group", "Save", "Priority rule"] {
            #expect(!SnapshotCheck.isMisread(other, of: "Unchanged"), "\(other)")
        }
    }

    @Test func theBlankCheckTellsAnEmptyPictureFromADrawnOne() throws {
        let size = CGSize(width: 240, height: 120)
        let empty = try #require(SnapshotTests.picture(of: SnapshotTests.host(Color.clear, size: size, appearance: .aqua, style: .borderless)))
        let drawn = try #require(SnapshotTests.picture(of: SnapshotTests.host(Text("Drawn").font(.title), size: size, appearance: .aqua, style: .borderless)))
        #expect(SnapshotCheck.drawnShare(empty) == 0)
        #expect(SnapshotCheck.drawnShare(drawn) > SnapshotCheck.leastDrawnShare)
    }
}
