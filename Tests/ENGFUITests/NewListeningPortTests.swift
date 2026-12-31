import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("New listening ports") struct NewListeningPortTests {
    private final class Ports: @unchecked Sendable { var open: [ListeningSocket] = [] }

    private func socket(_ name: String, _ port: UInt16, address: String = "*", signing: CodeSigning = CodeSigning(kind: .adHoc)) -> ListeningSocket {
        ListeningSocket(app: AppIdentity(name: name, path: "/usr/local/bin/\(name)", signing: signing), pid: 9, address: address, port: port)
    }

    private func found(_ m: AppModel, _ now: Date) -> [SecurityAlert] {
        m.refreshSecurityIntelligence(now: now)
        return m.securityAlerts.filter { $0.kind == .newListeningPort }
    }

    @Test func aPortOpenedLaterIsReportedOnceForADay() async throws {
        let m = AppModel.preview, ports = Ports(), now = Date()
        m.listeningScanner = { ports.open }
        ports.open = [socket("sshd", 22, signing: .apple)]
        await m.pollListeners(now: now)?.value
        ports.open += [socket("early", 7_000)]
        await m.pollListeners(now: now)?.value
        #expect(found(m, now).isEmpty)
        m.listenerWatch.looks = ListenerWatch.learningLooks
        ports.open += [socket("server", 8_000), socket("local", 9_000, address: "127.0.0.1"), socket("sshd", 2_222, signing: .apple)]
        await m.pollListeners(now: now.addingTimeInterval(60))?.value
        let first = found(m, now.addingTimeInterval(60))
        #expect(Set(first.map(\.message)) == ["server started to accept connections from the network. TCP port: 8000",
                                              "sshd started to accept connections from the network. TCP port: 2222"])
        #expect(first.first { $0.entity == "app:server" }?.severity == .warning && first.first { $0.entity == "app:sshd" }?.severity == .info)
        await m.pollListeners(now: now.addingTimeInterval(120))?.value
        #expect(found(m, now.addingTimeInterval(120)).allSatisfy { $0.occurredAt == now.addingTimeInterval(60) })
        #expect(found(m, now.addingTimeInterval(90_000)).isEmpty)
    }

    @Test func oneNameSpelledInTwoWaysIsOneFinding() {
        var watch = ListenerWatch()
        let now = Date()
        watch.looks = ListenerWatch.learningLooks
        let isChanged = watch.observe([socket("Caf\u{E9}", 8_000), socket("Cafe\u{301}", 8_001)], now: now)
        let found = watch.findings(now: now)
        #expect(isChanged && found.count == 1 && found[0].message.hasSuffix("TCP port: 8000, 8001"))
        let isChangedAgain = watch.observe([socket("Cafe\u{301}", 8_000)], now: now)
        #expect(!isChangedAgain)
    }

    @Test func aFailedLookLearnsNothingAndAProgramWithoutAPathIsLeftOut() async {
        let m = AppModel.preview, ports = Ports(), now = Date()
        m.listeningScanner = { ports.open }
        await m.pollListeners(now: now)?.value
        #expect(m.listenerWatch.looks == 0)
        ports.open = [socket("sshd", 22)]
        await m.pollListeners(now: now)?.value
        m.listenerWatch.looks = ListenerWatch.learningLooks
        ports.open = [ListeningSocket(app: AppIdentity(name: "gone", path: "", signing: CodeSigning(kind: .unsigned)), pid: 9, address: "*", port: 80)]
        await m.pollListeners(now: now)?.value
        #expect(found(m, now).isEmpty)
    }

    @Test func turnedOffItReadsNothingAndLearnsAnewAfterwards() async {
        let m = AppModel.preview, ports = Ports(), now = Date()
        m.listeningScanner = { ports.open }
        ports.open = [socket("sshd", 22)]
        await m.pollListeners(now: now)?.value
        m.listenerWatch.looks = ListenerWatch.learningLooks
        m.updateSettings { $0.alertsIgnoredKinds = [SecurityAlertKind.newListeningPort.rawValue] }
        #expect(m.pollListeners(now: now) == nil && m.listenerWatch.looks == 0)
        ports.open += [socket("server", 8_000)]
        m.updateSettings { $0.alertsIgnoredKinds = [] }
        await m.pollListeners(now: now)?.value
        #expect(found(m, now).isEmpty)
    }

    @Test func whatIsKnownSurvivesBeingSaved() throws {
        var watch = ListenerWatch()
        _ = watch.observe([socket("sshd", 22)], now: Date(timeIntervalSince1970: 1_800_000_000))
        var read = try JSONDecoder().decode(ListenerWatch.self, from: JSONEncoder().encode(watch))
        #expect(read == watch)
        let isChanged = read.observe([socket("sshd", 22)], now: Date(timeIntervalSince1970: 1_800_000_060))
        #expect(!isChanged && read.looks == 2)
    }

    @Test func theKeyFollowsTheSignerAndNotTheVersion() {
        func key(_ path: String, bundle: String? = nil, _ signing: CodeSigning) -> String {
            ListenerWatch.key(AppIdentity(name: "x", bundleID: bundle, path: path, signing: signing))
        }
        let adHoc = CodeSigning(kind: .adHoc), team = CodeSigning(kind: .developerID, teamID: "TEAM123456")
        #expect(key("/opt/homebrew/Cellar/node/22.1.0/bin/node", adHoc) == key("/opt/homebrew/Cellar/node/22.2.0/bin/node", adHoc))
        #expect(key("/Applications/A.app/a", bundle: "org.a", team) == key("/Users/me/A.app/a", bundle: "org.a", team))
        #expect(key("/Applications/A.app/a", bundle: "org.a", team) != key("/Applications/A.app/a", bundle: "org.a", adHoc))
        #expect(key("/Applications/A.app/a", bundle: "org.a", adHoc) != key("/tmp/A.app/a", bundle: "org.a", adHoc))
    }

    @Test func learningTakesADayOfLooksAndBeginsAgainAfterALongGap() {
        var watch = ListenerWatch()
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        for minute in 0 ..< ListenerWatch.learningLooks { _ = watch.observe([socket("sshd", UInt16(minute == 1_439 ? 23 : 22))], now: start.addingTimeInterval(Double(minute) * 60)) }
        let day = start.addingTimeInterval(86_400)
        #expect(watch.findings(now: day).isEmpty)
        _ = watch.observe([socket("sshd", 24)], now: day)
        #expect(watch.findings(now: day).count == 1)
        let later = day.addingTimeInterval(61 * 86_400)
        _ = watch.observe([socket("sshd", 22), socket("server", 80)], now: later)
        #expect(watch.findings(now: later).isEmpty && watch.looks == 1)
    }

    @Test func aProgramWithTheIdentifierOfENGFIsReported() {
        var watch = ListenerWatch()
        let now = Date(), fake = AppIdentity(name: "fake", bundleID: FilterIPC.appBundleID, path: "/tmp/fake", signing: CodeSigning(kind: .adHoc))
        _ = watch.observe([socket("sshd", 22)], now: now)
        watch.looks = ListenerWatch.learningLooks
        _ = watch.observe([ListeningSocket(app: fake, pid: 9, address: "*", port: 4_444)], now: now)
        #expect(watch.findings(now: now).map(\.entity) == ["app:fake"])
    }

    @Test func programsWithOneNameShareAFindingWithAllTheirPorts() {
        var watch = ListenerWatch()
        let now = Date(), other = AppIdentity(name: "server", path: "/tmp/server", signing: CodeSigning(kind: .adHoc))
        _ = watch.observe([socket("sshd", 22)], now: now)
        watch.looks = ListenerWatch.learningLooks
        _ = watch.observe([socket("server", 80), ListeningSocket(app: other, pid: 8, address: "*", port: 81)], now: now)
        #expect(watch.findings(now: now).map(\.message) == ["server started to accept connections from the network. TCP port: 80, 81"])
    }

    @Test func loopbackInEveryFormStaysOut() {
        #expect(ListeningSocket(app: .kernel, pid: 1, address: "fe80::1", port: 80).isLoopback && !ListeningSocket.isLoopback("fe80::1"))
        #expect(["::1", "127.0.0.1", "::ffff:127.0.0.1"].allSatisfy(ListeningSocket.isLoopback))
        #expect(!["*", "192.0.2.1", "fe80::12"].contains(where: ListeningSocket.isLoopback))
    }
}
