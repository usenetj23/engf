import Foundation
import Testing
@testable import ENGFCore

@Suite struct MacExposureDifferentialTests {
    private static let ports: [UInt16] = [22, 80, 443, 445, 631, 2049, 3031, 3283, 3689, 5000, 5900, 7000, 8080]
    private static let names = ["launchd", "AirPlayXPCHelper", "ControlCenter", "httpd", "node", "İ AIRPLAY é", ""]
    private static let states: [MacSettingState] = [.on, .off, .unknown]
    private static let paths: [WritableKeyPath<MacSettings, MacSettingState> & Sendable] = [
        \.firewall, \.stealthMode, \.blockAllIncoming, \.allowsSignedDownloads, \.airDrop, \.airDropEveryone, \.airPlayReceiver, \.screenSharing,
        \.fileSharing, \.printerSharing, \.remoteLogin, \.remoteManagement, \.remoteAppleEvents, \.internetSharing, \.mediaSharing,
        \.mediaPublicSharing, \.httpServer, \.nfsExports, \.smbGuestAccess, \.sshPasswordLogin, \.sshRootLogin, \.vncLegacyPasswords, \.insecureKeyExchange,
    ]

    @Test func theRowsAreWhatTheyWere() {
        var random = SeededGenerator(21), details: [String: Int] = [:], weights: Set<String> = []
        for _ in 0..<20_000 {
            var settings = MacSettings()
            for path in Self.paths { settings[keyPath: path] = Self.states.randomElement(using: &random)! }
            settings.sshRootLoginKeysOnly = Bool.random(using: &random)
            let sockets = (0..<Int.random(in: 0...6, using: &random)).map { _ in
                ListeningSocket(app: AppIdentity(name: Self.names.randomElement(using: &random)!, path: "/bin/a", signing: .apple), pid: 1,
                                address: ["*", "*", "192.168.1.5", "127.0.0.1", "::1", "fe80::1"].randomElement(using: &random)!,
                                port: Self.ports.randomElement(using: &random)!)
            }
            let posture = MacExposurePosture(isEnforcing: Int.random(in: 0..<4, using: &random) > 0, deniesIncoming: Bool.random(using: &random),
                                             onUnknownNetwork: Bool.random(using: &random), interface: [.wifi, .ethernet].randomElement(using: &random)!)
            let seed = Int.random(in: 0..<1_000_000, using: &random), openness = Int.random(in: 0...3, using: &random)
            func ask(_ asked: inout [ConnectionRequest], _ request: ConnectionRequest) -> Verdict? {
                asked.append(request)
                let port = Int(request.localPort ?? 0), name = request.app.path.utf8.reduce(0) { ($0 &* 31 &+ Int($1)) % 9_973 }
                switch (seed &+ port &* 7 &+ name &+ (request.onLocalSubnet ? 3 : 0)) % 12 {
                case 0..<openness: return seed % 5 == 0 ? nil : Verdict(action: seed % 3 == 0 ? .ask : .allow, source: .filterDisabled, reason: "")
                default: return Verdict(action: .deny, source: .filterDisabled, reason: "")
                }
            }
            var asked: [ConnectionRequest] = [], askedBefore: [ConnectionRequest] = []
            let new = MacExposureEngine.evaluate(settings: settings, sockets: sockets, posture: posture) { ask(&asked, $0) }
            let old = ReferenceMacExposureEngine.evaluate(settings: settings, sockets: sockets, posture: posture) { ask(&askedBefore, $0) }
            guard new == old, asked == askedBefore else {
                Issue.record("\(settings)\n\(sockets)\n\(posture)\nnew \(new)\nold \(old)")
                return
            }
            for item in new {
                details[item.detail.filter { !$0.isNumber }, default: 0] += 1
                weights.insert("\(item.id) \(item.state) \(item.weight)")
            }
        }
        for each in ["Off", "On", "Status unknown", "On, on this unknown network", "On, for everyone", "On, not listening", "On, keys only",
                     "Off, eNGF denies incoming connections", "On, blocks all incoming connections", "On, port  open to every network",
                     "On, ports  and  open to every network", "On, port  open on this unknown network", "On, port  open to the local network",
                     "On, port , blocking by eNGF not confirmed", "On, ports  and , blocking by eNGF not confirmed"] {
            #expect(details[each, default: 0] >= 10, "\(each): \(details[each, default: 0])")
        }
        #expect(weights.count >= 60, "\(weights.count)")
    }

    @Test func everySettingIsSentInItsPlace() {
        let posture = MacExposurePosture(isEnforcing: true, deniesIncoming: false, onUnknownNetwork: false)
        for base in [MacSettingState.off, .on] {
            for path in Self.paths {
                var settings = MacSettings()
                for other in Self.paths { settings[keyPath: other] = base }
                settings[keyPath: path] = base == .on ? .off : .on
                let new = MacExposureEngine.evaluate(settings: settings, sockets: [], posture: posture) { _ in nil }
                #expect(new == ReferenceMacExposureEngine.evaluate(settings: settings, sockets: [], posture: posture) { _ in nil }, "\(path)")
            }
        }
    }
}
