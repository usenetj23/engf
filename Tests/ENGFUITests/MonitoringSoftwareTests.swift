import AppKit
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Monitoring software on screen") struct MonitoringSoftwareTests {
    private let agent = AppIdentity(name: "Falcon", bundleID: "com.crowdstrike.falcon.App", path: "/Applications/Falcon.app",
                                    signing: CodeSigning(kind: .developerID, signerName: "CrowdStrike Inc.", teamID: "X9E956P446", identifier: "com.crowdstrike.falcon.App"))

    @Test func theIdentityCardSaysWhatItIs() {
        _ = NSApplication.shared
        func height(_ app: AppIdentity) -> CGFloat { NSHostingView(rootView: InspectedAppIdentityCard(app: app).frame(width: 300)).fittingSize.height }
        var other = agent
        other.signing.teamID = "ABCDE12345"
        #expect(height(agent) > height(other) + 30)
    }

    @Test func snapshotIdentityAndNote() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let out = URL(fileURLWithPath: dir)
        let note = try #require(MonitoringSoftware(agent)?.summary)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(InspectedAppIdentityCard(app: agent).padding(), size: CGSize(width: 330, height: 460), appearance: scheme,
                                     to: out.appendingPathComponent("monitoring-identity-\(name).png"))
            try SnapshotTests.render(AlertPackageNote(text: note, symbol: "building.2").padding(), size: CGSize(width: ConnectionAlertView.decisionWidth, height: 130),
                                     appearance: scheme, to: out.appendingPathComponent("monitoring-question-\(name).png"))
        }
    }
}
