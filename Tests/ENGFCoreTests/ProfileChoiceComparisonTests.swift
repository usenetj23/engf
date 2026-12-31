import Foundation
import Testing
@testable import ENGFCore

@Suite("Profiles by network in the library as in Swift") struct ProfileChoiceComparisonTests {
    private let subnets = (0..<4).map { CIDR("192.168.\($0).0/24")! }
    private var signatures: [NetworkSignature] { subnets.map { NetworkSignature(subnet: $0, gatewayMAC: "aa:bb:cc:dd:ee:01")! } }

    private func some<T: Hashable>(_ values: [T], _ most: Int) -> Set<T> { Set(values.shuffled().prefix(Int.random(in: 0...most))) }
    private func flag(_ oneIn: Int) -> Bool { Int.random(in: 0..<oneIn) == 0 }

    private func network() -> NetworkContext {
        var network = NetworkContext(ssid: ["Home", "Café", nil].randomElement()!, isEthernet: flag(3), signatures: some(signatures, 3),
                                     subnets: flag(4) ? some(subnets, 2) : [], isExpensive: flag(5))
        network.isTunneled = flag(5)
        network.isVPNServiceConnected = flag(6)
        return network
    }

    private func profile() -> Profile {
        var profile = Profile(name: "P", wifiNetworks: Array(some(["Home", "Café", "Work"], 2)), activatesOnEthernet: flag(5), isFallback: flag(4), autoSwitch: !flag(5),
                              sortOrder: Int.random(in: -2...3))
        profile.activatesOnHotspot = [true, false, nil, nil].randomElement()!
        profile.activatesWithVPN = [true, false, nil, nil].randomElement()!
        profile.activatesAtDailyBytes = [nil, 0, 5, 10].randomElement()!
        return profile
    }

    @Test func everyQuestionIsAnsweredAlike() {
        var answers: [String: Set<Bool>] = [:]
        for _ in 0..<20_000 {
            let profiles = (0..<Int.random(in: 0...6)).map { _ in profile() }, network = network()
            var bound: [UUID: Set<NetworkSignature>] = [:]
            for profile in profiles where flag(2) { bound[profile.id] = some(signatures, 2) }
            if flag(5) { bound[UUID()] = some(signatures, 2) }
            func id() -> UUID? { flag(4) ? nil : profiles.randomElement()?.id ?? UUID() }

            func compare(_ name: String, _ new: Profile?, _ old: Profile?) {
                #expect(new?.id == old?.id, "\(name)")
                answers[name, default: []].insert(old == nil)
            }
            compare("select", ProfileSwitcher.select(from: profiles, for: network, networks: bound), ReferenceProfileSwitcher.select(from: profiles, for: network, networks: bound))
            let used = UInt64.random(in: 0...12)
            compare("limit", ProfileSwitcher.overDataLimit(profiles, used: used), ReferenceProfileSwitcher.overDataLimit(profiles, used: used))
            let active = id(), scheduled = flag(4) ? id() : nil
            compare("here", ProfileSwitcher.here(from: profiles, for: network, networks: bound, active: active, scheduled: scheduled),
                    ReferenceProfileSwitcher.here(from: profiles, for: network, networks: bound, active: active, scheduled: scheduled))
            let before = id(), leaving = flag(2), same = flag(2)
            compare("change", ProfileSwitcher.afterChange(from: profiles, for: network, networks: bound, leavingVPN: leaving, beforeVPN: before, isSamePlace: same),
                    ReferenceProfileSwitcher.afterChange(from: profiles, for: network, networks: bound, leavingVPN: leaving, beforeVPN: before, isSamePlace: same))
            let unknown = ReferenceProfileSwitcher.isUnknown(network, profiles: profiles, networks: bound)
            #expect(ProfileSwitcher.isUnknown(network, profiles: profiles, networks: bound) == unknown)
            answers["unknown", default: []].insert(unknown)
            for profile in profiles {
                let networks = bound[profile.id] ?? [], matches = profile.formerlyMatches(network, networks: networks)
                #expect(profile.matches(network, networks: networks) == matches)
                answers["matches", default: []].insert(matches)
            }
        }
        #expect(answers.count == 6 && answers.values.allSatisfy { $0.count == 2 })
    }

    @Test func theServerIsJudgedAlike() {
        let start = Date(timeIntervalSinceReferenceDate: 1_000), names = ["a", "b", "c", "x", nil]
        for _ in 0..<5_000 {
            let records = (0..<Int.random(in: 0...7)).map { _ in
                DNSQueryRecord(time: start.addingTimeInterval(Double(Int.random(in: -1...3))), name: "n.example", type: "A", application: nil,
                               result: [.answered, .failed, .failed, .blocked].randomElement()!, resolver: names.randomElement()!, milliseconds: nil)
            }
            #expect(DNSUpstreamHealth.assess(records, primary: "a", backups: ["b", "c"], since: start)
                == DNSUpstreamHealth.formerlyAssess(records, primary: "a", backups: ["b", "c"], since: start))
        }
    }
}
