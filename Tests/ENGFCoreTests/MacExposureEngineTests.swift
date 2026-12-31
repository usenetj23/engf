import Foundation
import Synchronization
import Testing
@testable import ENGFCore

@Suite("MacExposureEngine") struct MacExposureEngineTests {
    static let launchd = AppIdentity(name: "launchd", path: "/sbin/launchd", signing: .apple)
    static let airPlay = AppIdentity(name: "AirPlay Receiver", path: "/usr/libexec/AirPlayXPCHelper", signing: .apple)
    static let node = AppIdentity(name: "node", path: "/opt/homebrew/bin/node", signing: .adHoc)

    static func socket(_ port: UInt16, app: AppIdentity = launchd, address: String = "*") -> ListeningSocket {
        ListeningSocket(app: app, pid: 1, address: address, port: port)
    }

    static let enforcing = MacExposurePosture(isEnforcing: true, deniesIncoming: true, onUnknownNetwork: false)

    static func items(_ settings: MacSettings, _ sockets: [ListeningSocket], rules: [Rule] = [],
                      incoming: IncomingDefault = .deny, allowLocal: Bool = false,
                      posture: MacExposurePosture = enforcing, asked: (@Sendable (ConnectionRequest) -> Void)? = nil) -> [MacExposureItem] {
        let profile = Profile(name: "Home", incomingDefault: incoming, enabledGroupIDs: [Fx.group.id])
        let engine = RuleEngine(rules: rules, groups: [Fx.group], profile: profile, mode: .alert,
                                allowIncomingFromLocalNetwork: allowLocal)
        return MacExposureEngine.evaluate(settings: settings, sockets: sockets, posture: posture) { request in
            asked?(request)
            return engine.evaluate(request, now: Fx.t0)
        }
    }

    static func item(_ id: String, in items: [MacExposureItem]) -> MacExposureItem? { items.first { $0.id == id } }

    static var sshOn: MacSettings {
        var settings = MacSettings()
        settings.remoteLogin = .on
        return settings
    }

    @Test func aServiceThatIsOnIsUnknownWhenTheSocketsCannotBeRead() throws {
        func ssh(_ sockets: [ListeningSocket]?) throws -> MacExposureItem {
            try #require(Self.item("remoteLogin", in: MacExposureEngine.evaluate(settings: Self.sshOn, sockets: sockets, posture: Self.enforcing) { _ in nil }))
        }
        #expect(try ssh([]).detail == "On, not listening")
        let unread = try ssh(nil)
        #expect(unread.state == .unknown && unread.detail == "Status unknown" && unread.reach == nil && !unread.needsAttention)
    }

    @Test func anAnswerThatCannotBeReadShowsEveryRowAsUnknown() {
        let rows = MacExposureEngine.unreadable
        #expect(rows.count == 20 && Set(rows.map(\.id)).count == 20)
        #expect(rows.allSatisfy { $0.state == .unknown && $0.detail == "Status unknown" && !$0.title.isEmpty })
    }

    @Test func aRuleForTheServicesProgramCounts() throws {
        var settings = MacSettings()
        settings.screenSharing = .on
        let program = MacExposureEngine.programIdentity(
            "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd")
        let ref = AppRef(name: program.name, bundleID: nil, teamID: nil, path: program.path, identifyBy: .path)
        let allow = Fx.rule(.allow, app: .app(ref), port: .single(5900), direction: .incoming)
        let item = try #require(Self.item("screenSharing", in: Self.items(settings, [Self.socket(5900)], rules: [allow])))
        #expect(item.reach == .everyNetwork)
        let none = try #require(Self.item("screenSharing", in: Self.items(settings, [Self.socket(5900)])))
        #expect(none.reach == .notConfirmed && none.detail == "On, port 5900, blocking by eNGF not confirmed")
    }

    @Test func theProbeArrivesOnTheInterfaceInUse() {
        let seen = Mutex<[NetworkInterface]>([])
        let wired = MacExposurePosture(isEnforcing: true, deniesIncoming: true, onUnknownNetwork: false, interface: .ethernet)
        _ = Self.items(Self.sshOn, [Self.socket(22)], posture: wired) { request in seen.withLock { $0.append(request.interface) } }
        let interfaces = seen.withLock { $0 }
        #expect(!interfaces.isEmpty && interfaces.allSatisfy { $0 == .ethernet })
    }

    @Test func rootLoginWithKeysOnlyIsLow() throws {
        var settings = Self.sshOn
        settings.sshRootLogin = .on
        settings.sshRootLoginKeysOnly = true
        let keys = try #require(Self.item("sshRoot", in: Self.items(settings, [Self.socket(22)])))
        #expect(keys.detail == "On, keys only" && keys.weight == .low && keys.needsAttention)
        settings.sshRootLoginKeysOnly = false
        let any = try #require(Self.item("sshRoot", in: Self.items(settings, [Self.socket(22)])))
        #expect(any.detail == "On" && any.weight == .medium)
    }

    @Test func sshAllowedIsHighAndPublic() {
        let allow = Fx.rule(.allow, port: .single(22), direction: .incoming)
        let ssh = Self.item("remoteLogin", in: Self.items(Self.sshOn, [Self.socket(22)], rules: [allow]))
        #expect(ssh?.reach == .everyNetwork)
        #expect(ssh?.weight == .high)
        #expect(ssh?.state == .attention && ssh?.needsAttention == true)
        #expect(ssh?.detail == "On, port 22 open to every network")
    }

    @Test func deniedButUnconfirmedPortIsNotConfirmed() {
        let ssh = Self.item("remoteLogin", in: Self.items(Self.sshOn, [Self.socket(22)]))
        #expect(ssh?.reach == .notConfirmed)
        #expect(ssh?.weight == .high, "no lower weight without a live test")
        #expect(ssh?.detail == "On, port 22, blocking by eNGF not confirmed")
    }

    @Test func inactiveFilterMeansEveryNetwork() {
        let off = MacExposurePosture(isEnforcing: false, deniesIncoming: true, onUnknownNetwork: false)
        let ssh = Self.item("remoteLogin", in: Self.items(Self.sshOn, [Self.socket(22)], posture: off))
        #expect(ssh?.reach == .everyNetwork)
        #expect(ssh?.weight == .high)
    }

    @Test func localNetworkOnly() {
        var settings = MacSettings()
        settings.screenSharing = .on
        let sharing = Self.item("screenSharing", in: Self.items(settings, [Self.socket(5900)], allowLocal: true))
        #expect(sharing?.reach == .localNetwork)
        #expect(sharing?.detail == "On, port 5900 open to the local network")
    }

    @Test func airPlayOnAnUnknownNetwork() {
        let unknown = MacExposurePosture(isEnforcing: true, deniesIncoming: true, onUnknownNetwork: true)
        let sockets = [Self.socket(5000, app: Self.airPlay), Self.socket(7000, app: Self.airPlay)]
        let airPlay = Self.item("airPlayReceiver", in: Self.items(MacSettings(), sockets, allowLocal: true, posture: unknown))
        #expect(airPlay?.reach == .localNetwork)
        #expect(airPlay?.weight == .high, "medium raised on a network no profile knows")
        #expect(airPlay?.detail == "On, ports 5000 and 7000 open on this unknown network")
        let known = Self.item("airPlayReceiver", in: Self.items(MacSettings(), sockets, allowLocal: true))
        #expect(known?.weight == .medium)
    }

    @Test func anotherProgramOnAirPlaysPortIsNotAirPlay() {
        let airPlay = Self.item("airPlayReceiver", in: Self.items(MacSettings(), [Self.socket(5000, app: Self.node)]))
        #expect(airPlay?.state == .unknown, "the preference is unread and the socket is node's")
    }

    @Test func loopbackSocketIsNotExposure() {
        let ssh = Self.item("remoteLogin", in: Self.items(Self.sshOn, [Self.socket(22, address: "127.0.0.1")]))
        #expect(ssh?.reach == .notListening)
        #expect(ssh?.weight == .info && ssh?.needsAttention == false)
    }

    @Test func offAndUnknownAreNeverCounted() {
        var settings = MacSettings()
        settings.remoteLogin = .off
        let items = Self.items(settings, [])
        #expect(Self.item("remoteLogin", in: items)?.state == .inOrder)
        #expect(Self.item("fileSharing", in: items)?.state == .unknown)
        #expect(!items.contains { $0.needsAttention }, "every other setting is unknown")
    }

    @Test func firewallOffWeighsLowWhileENGFDeniesIncoming() {
        var settings = MacSettings()
        settings.firewall = .off
        let low = Self.item("firewall", in: Self.items(settings, []))
        #expect(low?.weight == .low)
        #expect(low?.detail == "Off, eNGF denies incoming connections")
        let open = MacExposurePosture(isEnforcing: true, deniesIncoming: false, onUnknownNetwork: false)
        #expect(Self.item("firewall", in: Self.items(settings, [], posture: open))?.weight == .medium)
    }

    @Test func dependentChecksFollowTheirService() {
        var settings = Self.sshOn
        settings.sshPasswordLogin = .on
        settings.sshRootLogin = .off
        settings.vncLegacyPasswords = .on
        let items = Self.items(settings, [Self.socket(22)])
        #expect(Self.item("sshPassword", in: items)?.needsAttention == true)
        #expect(Self.item("sshRoot", in: items)?.state == .inOrder)
        #expect(Self.item("vncLegacy", in: items) == nil, "Screen Sharing and Remote Management are not on")
    }

    @Test func remoteManagementFoundByItsSocket() {
        let ard = AppIdentity(name: "ARDAgent", path: "/System/Library/CoreServices/RemoteManagement/ARDAgent.app", signing: .apple)
        var settings = MacSettings()
        settings.vncLegacyPasswords = .on
        let items = Self.items(settings, [Self.socket(3283, app: ard)])
        #expect(Self.item("remoteManagement", in: items)?.reach == .notConfirmed)
        #expect(Self.item("vncLegacy", in: items)?.weight == .high)
    }

    @Test func textsUseNoForbiddenCharacters() {
        var settings = MacSettings()
        for path: WritableKeyPath<MacSettings, MacSettingState> in [\.remoteLogin, \.screenSharing, \.airDrop, \.airDropEveryone,
                                                                  \.internetSharing, \.firewall, \.sshPasswordLogin] {
            settings[keyPath: path] = .on
        }
        settings.firewall = .off
        let postures = [Self.enforcing, MacExposurePosture(isEnforcing: false, deniesIncoming: false, onUnknownNetwork: true)]
        let texts = postures.flatMap { Self.items(settings, [Self.socket(22), Self.socket(5900)], posture: $0) }
            .flatMap { [$0.title, $0.detail, $0.help] }
        let forbidden: [Character] = ["\u{2014}", "\u{2013}", "\u{00B7}", "\u{2022}"]
        for text in texts { #expect(!text.contains { forbidden.contains($0) }, "\(text)") }
    }
}

@Suite("MacCheck") struct MacCheckTests {
    static func checkItem(_ id: String, _ status: Status, _ severity: Severity) -> SecurityCheckItem {
        SecurityCheckItem(id: id, title: id, category: .system, severity: severity, status: status, detail: "")
    }

    @Test func countsExposureAndSystemRowsThatNeedAttention() {
        var settings = MacSettingsReaderFixture.sshOn
        settings.firewall = .on
        let exposure = MacExposureEngine.evaluate(settings: settings, sockets: [MacExposureEngineTests.socket(22)],
                                                  posture: MacExposureEngineTests.enforcing) { _ in nil }
        let checkup = SecurityCheckupReport(items: [
            Self.checkItem("filevault", .fail, .high), Self.checkItem("updates", .warn, .low),
            Self.checkItem("sip", .pass, .info), Self.checkItem("loginItems", .warn, .medium),
            Self.checkItem("wifi", .skipped, .info),
        ])
        let check = MacCheck(exposure: exposure, checkup: checkup, checkedAt: Fx.t0)
        #expect(check.system.map(\.id) == ["sip", "filevault", "updates", "wifi"], "login items are not part of This Mac")
        #expect(check.attentionCount == 2)
    }

    @Test func nothingReadNothingCounted() {
        let check = MacCheck(exposure: MacExposureEngine.evaluate(settings: MacSettings(), sockets: [],
                                                                  posture: MacExposureEngineTests.enforcing) { _ in nil },
                             checkup: SecurityCheckupReport(items: []), checkedAt: Fx.t0)
        #expect(check.attentionCount == 0)
    }
}

enum MacSettingsReaderFixture {
    static var sshOn: MacSettings {
        var settings = MacSettings()
        settings.remoteLogin = .on
        return settings
    }
}
