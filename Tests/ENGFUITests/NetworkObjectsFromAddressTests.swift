import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor @Suite("Network objects from an address") struct NetworkObjectsFromAddressTests {
    @Test func theKindFollowsTheEntry() {
        let m = AppModel.preview
        for (entry, kind) in [("192.168.1.18", HostGroup.Kind.host), ("*.example.com", .host), ("example.com", .host), ("10.0.0.0/24", .network),
                              ("10.0.0.5-10.0.0.9", .range)] {
            let object = m.addNetworkObject(entry)
            #expect(object?.kind == kind && object?.entries == [entry] && object?.isWellFormed == true)
        }
        #expect(m.addNetworkObject("300.1.1.1") == nil)
        #expect(m.hostGroups.count == 5)
    }

    @Test func anObjectIsNotMadeTwice() {
        let m = AppModel.preview
        m.addHostGroup(name: "Group", entries: ["192.168.1.18"])
        let first = m.addNetworkObject("192.168.1.18")
        #expect(m.addNetworkObject(" 192.168.1.18/32 ")?.id == first?.id)
        #expect(m.hostGroups.count == 2)
    }

    @Test func theRuleListNamesAServerByItsObject() throws {
        let m = AppModel.preview
        let group = RuleGroup(name: "VPNs")
        m.groups = [group]
        let address = try #require(CIDR("203.0.113.5"))
        m.rules = [Rule(action: .allow, condition: RuleCondition(server: .cidr(address)), groupID: group.id)]
        #expect(m.ruleRows(suggestions: [:]).first?.serverText == "203.0.113.5")
        #expect(m.ruleRows(suggestions: [:]).first?.serverAddress == nil)
        let object = try #require(m.addNetworkObject("203.0.113.5", name: "Office VPN"))
        let row = try #require(m.ruleRows(suggestions: [:]).first)
        #expect(row.serverText == "Office VPN" && row.serverAddress == "203.0.113.5")
        #expect(row.matches(search: "0.113.5", in: .server) && row.matches(search: "office"))
        var moved = object
        moved.entries = ["203.0.113.6"]
        m.updateHostGroup(moved)
        #expect(m.ruleRows(suggestions: [:]).first?.serverText == "203.0.113.5")
    }

    @Test func theSheetAddsOnlyWhatReadsAndIsNew() {
        let m = AppModel.preview
        m.addNetworkObject("203.0.113.5", name: "Office VPN")
        func can(_ drafts: (String, String)...) -> Bool {
            NewNetworkObjectSheet.canAdd(drafts.map { NetworkObjectDraft(name: $0.0, entry: $0.1) }, in: m)
        }
        #expect(can(("Server", "203.0.113.6")) && can(("A", "203.0.113.6"), ("B", "203.0.113.0/24")))
        #expect(!can(("  ", "203.0.113.6")) && !can(("A", "203.0.113")) && !can(("A", "203.0.113.5/32")))
        #expect(!can(("A", "203.0.113.6"), ("B", "203.0.113.6")))
        #expect(m.objectDraft("203.0.113.6", name: "WETECH").name == "WETECH" && m.objectDraft("203.0.113.6", name: " ").name == "203.0.113.6")
    }

    @Test func aRuleServerIsWrittenAsAnEntry() {
        #expect(AppModel.objectEntry(for: .domain("example.com")) == "*.example.com")
        #expect(CIDR("10.0.0.0/8").flatMap { AppModel.objectEntry(for: .cidr($0)) } == "10.0.0.0/8")
        #expect(AppModel.objectEntry(for: .any) == nil && AppModel.objectEntry(for: .regex(".*")) == nil)
    }

    @Test func namesComeFromTheDeviceAndDNSWithoutControlCharacters() async {
        let m = AppModel.preview
        m.network.subnets = [CIDR("192.168.1.0/24")!]
        m.deviceNameProbe = { $0 == "192.168.1.18" ? "PLC\u{202E}-01" : "never asked" }
        m.reverseLookup = { _ in .answered("plc.lan") }
        let names = await m.deviceNames(of: "192.168.1.18")
        #expect(names.map(\.source) == ["NetBIOS", "DNS"])
        #expect(names.allSatisfy { !$0.name.unicodeScalars.contains("\u{202E}") })
        #expect(await m.deviceNames(of: "10.9.9.9").map(\.source) == ["DNS"])
        #expect(await m.deviceNames(of: "example.com").isEmpty)
    }

    @Test func twoChoicesInOneSectionStayTwo() {
        struct Host: View {
            @State var port = 0
            @State var transport = 0
            var body: some View {
                Form {
                    Section {
                        SegmentedChoice(title: "Port", selection: $port, options: [(0, "Any"), (1, "One")])
                        SegmentedChoice(title: "Protocol", selection: $transport, options: [(0, "Both"), (1, "TCP"), (2, "UDP")])
                    }
                }.formStyle(.grouped)
            }
        }
        let view = NSHostingView(rootView: Host())
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 500, height: 300), styleMask: [.titled], backing: .buffered, defer: false)
        window.isReleasedWhenClosed = false
        window.contentView = view
        view.layoutSubtreeIfNeeded()
        func controls(_ view: NSView) -> [NSSegmentedControl] { (view as? NSSegmentedControl).map { [$0] } ?? view.subviews.flatMap(controls) }
        #expect(controls(view).map(\.segmentCount).sorted() == [2, 3])
        window.close()
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] != nil)) func snapshotOfTheEditors() async throws {
        let dir = URL(fileURLWithPath: ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] ?? "")
        let m = AppModel.preview
        let object = try #require(m.addNetworkObject("192.168.1.18"))
        m.selectedHostGroupID = object.id
        struct Editor: View {
            @State var draft: RuleDraft
            var body: some View { Form { RuleConnectionFields(draft: $draft) }.formStyle(.grouped) }
        }
        let range = try #require(CIDR("192.168.1.18"))
        let draft = RuleDraft(rule: Rule(action: .allow, condition: RuleCondition(server: .cidr(range)), groupID: UUID()))
        let views: [(String, AnyView)] = [
            ("rule-connection", AnyView(Editor(draft: draft).environment(m))),
            ("new-object", AnyView(NewNetworkObjectSheet(request: NetworkObjectRequest(drafts: [NetworkObjectDraft(name: "WETECH", entry: "203.0.113.5")])) { _ in }.environment(m))),
            ("host-object", AnyView(HostGroupsScreen().environment(m))),
        ]
        for (name, view) in views {
            let host = NSHostingView(rootView: view)
            let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 820, height: 560), styleMask: [.titled], backing: .buffered, defer: false)
            window.isReleasedWhenClosed = false
            window.contentView = host
            for _ in 0..<20 { host.layoutSubtreeIfNeeded(); try await Task.sleep(for: .milliseconds(20)) }
            let picture = try #require(host.bitmapImageRepForCachingDisplay(in: host.bounds))
            host.cacheDisplay(in: host.bounds, to: picture)
            try #require(picture.representation(using: .png, properties: [:])).write(to: dir.appendingPathComponent(name + ".png"))
            window.close()
        }
    }
}
