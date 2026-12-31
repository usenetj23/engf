import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Capture access model") struct CaptureAccessModelTests {
    private final class Sent { var configs: [CaptureAccessConfig?] = []; var titles: [String] = [] }

    private func make() -> (AppModel, Sent) {
        let model = AppModel(store: try! Store(location: .memory))
        let sent = Sent()
        model.onCaptureAccessChanged = { sent.configs.append($0) }
        model.postNotification = { title, _, _ in sent.titles.append(title) }
        return (model, sent)
    }

    private let wireshark = CaptureProcess(path: "/Applications/Wireshark.app/Contents/MacOS/Wireshark",
                                           signingID: "org.wireshark.Wireshark", teamID: "7Q6X8D6Q3Y", pid: 7, isNameProven: true)

    private func event(_ process: CaptureProcess, denied: Bool = true, at seconds: TimeInterval = 0) -> CaptureAccessEvent {
        CaptureAccessEvent(process: process, decision: denied ? .deny : .allow, reason: .unknownProgram, enforced: denied,
                           at: Date(timeIntervalSince1970: 1_000 + seconds))
    }

    @Test func turningOnSendsThePolicyAndOffAsksForRemoval() throws {
        let (model, sent) = make()
        model.updateSettings(by: .user) { $0.captureAccessMode = .monitor }
        let config = try #require(sent.configs.last ?? nil)
        #expect(config.mode == .monitor && config.ownBundleID == FilterIPC.appBundleID)
        model.updateSettings(by: .user) { $0.captureAccessMode = .off }
        #expect(sent.configs.count == 2 && sent.configs.last! == nil)
    }

    @Test func rulesOfARefusedPolicyShowAsNotApplied() {
        let (model, _) = make()
        let kept = CaptureAccessRule(signingID: "com.apple.tcpdump", allow: false)
        let added = CaptureAccessRule(signingID: wireshark.signingID, teamID: wireshark.teamID, allow: true)
        model.updateSettings(by: .user) {
            $0.captureAccessMode = .monitor
            $0.captureAccessRules = [kept, added]
        }
        model.setCaptureAccessState(.active)
        #expect(model.isCaptureAccessRuleApplied(added))
        model.setCaptureAccessInForce(CaptureAccessConfig(mode: .monitor, rules: [kept], ownBundleID: FilterIPC.appBundleID))
        model.setCaptureAccessState(.policyRejected("no password"))
        #expect(model.isCaptureAccessRuleApplied(kept))
        #expect(!model.isCaptureAccessRuleApplied(added))
        model.setCaptureAccessInForce(nil)
        #expect(!model.isCaptureAccessRuleApplied(kept))
    }

    @Test func appliedRulesCompareByContentAndOrder() {
        let (model, _) = make()
        let deny = CaptureAccessRule(teamID: "7Q6X8D6Q3Y", allow: false)
        let allow = CaptureAccessRule(signingID: wireshark.signingID, teamID: wireshark.teamID, allow: true)
        model.updateSettings(by: .user) {
            $0.captureAccessMode = .monitor
            $0.captureAccessRules = [allow, deny]
        }
        let own = FilterIPC.appBundleID
        let copies = [CaptureAccessRule(signingID: allow.signingID, teamID: allow.teamID, allow: true),
                      CaptureAccessRule(teamID: deny.teamID, allow: false)]
        model.setCaptureAccessInForce(CaptureAccessConfig(mode: .monitor, rules: copies, ownBundleID: own))
        model.setCaptureAccessState(.active)
        #expect(model.isCaptureAccessRuleApplied(allow) && model.isCaptureAccessRuleApplied(deny))
        model.setCaptureAccessInForce(CaptureAccessConfig(mode: .monitor, rules: [deny, allow], ownBundleID: own))
        #expect(!model.isCaptureAccessRuleApplied(allow))
        #expect(model.isCaptureAccessRuleApplied(deny))
        model.setCaptureAccessInForce(CaptureAccessConfig(mode: .monitor, rules: [deny], ownBundleID: own))
        #expect(!model.isCaptureAccessRuleApplied(allow))
        model.setCaptureAccessInForce(nil)
        #expect(model.isCaptureAccessRuleApplied(allow))
    }

    @Test func otherSettingsDoNotTouchTheExtension() {
        let (model, sent) = make()
        model.updateSettings(by: .user) { $0.showLocations.toggle() }
        #expect(sent.configs.isEmpty)
    }

    @Test func rulesAreNamedByTheStrongestIdentity() throws {
        #expect(try #require(CaptureAccessRule.naming(wireshark, allow: true)).teamID == "7Q6X8D6Q3Y")
        let tcpdump = CaptureProcess(path: "/usr/sbin/tcpdump", signingID: "com.apple.tcpdump", isPlatformBinary: true)
        let platform = try #require(CaptureAccessRule.naming(tcpdump, allow: false))
        #expect(platform.signingID == "com.apple.tcpdump" && platform.teamID == nil && platform.path == nil)
        let adHoc = CaptureProcess(path: "/opt/tool", signingID: "tool")
        let byPath = try #require(CaptureAccessRule.naming(adHoc, allow: true))
        #expect(byPath.path == "/opt/tool" && byPath.signingID == nil)
        #expect(byPath.matches(adHoc))
        var claimed = wireshark
        claimed.isNameProven = false
        let allow = try #require(CaptureAccessRule.naming(claimed, allow: true)), deny = try #require(CaptureAccessRule.naming(claimed, allow: false))
        #expect(allow.path == claimed.path && allow.teamID == nil && allow.signingID == nil && allow.matches(claimed))
        #expect(deny.teamID == "7Q6X8D6Q3Y" && deny.matches(claimed))
        claimed.isNameProven = nil
        let unknown = try #require(CaptureAccessRule.naming(claimed, allow: true))
        #expect(unknown.path == claimed.path && unknown.teamID == nil && unknown.signingID == nil)
    }

    @Test func anAllowForAProgramWithoutHardenedRuntimeAlsoNamesItsPath() throws {
        var injectable = wireshark
        injectable.isHardenedRuntime = false
        let allow = try #require(CaptureAccessRule.naming(injectable, allow: true))
        #expect(allow.path == injectable.path && allow.teamID == "7Q6X8D6Q3Y" && allow.matches(injectable))
        #expect(allow.programTitle.hasSuffix(injectable.path))
        let deny = try #require(CaptureAccessRule.naming(injectable, allow: false))
        #expect(deny.path == nil)
    }

    @Test func noRuleIsMadeFromAnInexactPath() {
        let (model, _) = make()
        let mangled = CaptureProcess(path: "/opt/t\u{FFFD}ol", pathIsExact: false)
        #expect(CaptureAccessRule.naming(mangled, allow: false) == nil)
        #expect(model.setCaptureAccessRule(for: mangled, allow: false) != nil)
        #expect(model.settings.captureAccessRules.isEmpty)
    }

    @Test func aNewChoiceReplacesTheEarlierRuleForTheSameProgram() throws {
        let (model, sent) = make()
        model.setCaptureAccessRule(for: wireshark, allow: true)
        model.setCaptureAccessRule(for: wireshark, allow: false)
        #expect(model.settings.captureAccessRules.count == 1)
        #expect(model.settings.captureAccessRules.first?.allow == false)
        let id = try #require(model.settings.captureAccessRules.first?.id)
        model.removeCaptureAccessRule(id)
        #expect(model.settings.captureAccessRules.isEmpty)
        #expect(sent.configs.allSatisfy { $0 == nil })
    }

    @Test func aFullListRefusesANewRuleAndDropsNone() {
        let (model, _) = make()
        let full = (0..<CaptureAccessConfig.maximumRules).map { CaptureAccessRule(path: "/p\($0)", allow: true) }
        model.settings.captureAccessRules = full
        #expect(model.setCaptureAccessRule(for: wireshark, allow: true) != nil)
        #expect(model.settings.captureAccessRules == full)
        #expect(model.setCaptureAccessRule(for: CaptureProcess(path: "/p7"), allow: false) == nil)
        #expect(model.settings.captureAccessRules.count == full.count && model.settings.captureAccessRules.first?.allow == false)
    }

    @Test func noticesAreKeptNewestFirstAndBounded() {
        let (model, _) = make()
        model.settings.captureAccessMode = .monitor
        let batch = (0..<(AppModel.captureAccessEventLimit + 10)).map { event(wireshark, at: TimeInterval($0)) }
        model.receiveCaptureAccessEvents(batch)
        #expect(model.captureAccessEvents.count == AppModel.captureAccessEventLimit)
        #expect(model.captureAccessEvents.first == batch.last)
    }

    @Test func eachBatchPostsOneNotificationForItsNewestNotice() {
        let (model, sent) = make()
        model.settings.captureAccessMode = .monitor
        model.receiveCaptureAccessEvents([event(wireshark), event(wireshark, denied: false)])
        #expect(sent.titles == ["Packet capture by an unknown program"])
        model.receiveCaptureAccessEvents([event(wireshark)])
        #expect(sent.titles.last == "Packet capture denied")
        model.settings.notifyOnThreats = false
        model.receiveCaptureAccessEvents([event(wireshark)])
        #expect(sent.titles.count == 2)
    }

    @Test func noticesAfterOffAreDroppedAndOffClearsThem() {
        let (model, sent) = make()
        model.updateSettings(by: .user) { $0.captureAccessMode = .monitor }
        model.receiveCaptureAccessEvents([event(wireshark)])
        #expect(model.captureAccessEvents.count == 1)
        model.setCaptureAccessDropped(3)
        model.updateSettings(by: .user) { $0.captureAccessMode = .off }
        #expect(model.captureAccessEvents.isEmpty && model.captureAccessDroppedEvents == 0)
        model.receiveCaptureAccessEvents([event(wireshark)])
        #expect(model.captureAccessEvents.isEmpty && sent.titles.count == 1)
    }

    @Test func lostEventsFollowTheExtensionAndEndWithOff() {
        let (model, _) = make()
        model.updateSettings(by: .user) { $0.captureAccessMode = .monitor }
        model.setCaptureAccessLost(4)
        #expect(model.captureAccessLostEvents == 4)
        model.setCaptureAccessLost(0)
        #expect(model.captureAccessLostEvents == 0)
        model.setCaptureAccessLost(2)
        model.updateSettings(by: .user) { $0.captureAccessMode = .off }
        #expect(model.captureAccessLostEvents == 0)
        model.setCaptureAccessLost(2)
        #expect(model.captureAccessLostEvents == 0)
    }

    @Test func summaryNamesTheProgram() {
        #expect(AppModel.captureAccessSummary(event(wireshark)) == "Wireshark (org.wireshark.Wireshark) was denied a capture device.")
        #expect(AppModel.captureAccessSummary(event(CaptureProcess(path: "/opt/tool"), denied: false)) == "tool opened a capture device.")
    }
}
