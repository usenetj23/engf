import Foundation
import Testing
@testable import ENGFCore

@Suite struct HostNamesDifferentialTests {
    struct Random: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state ^= state << 13; state ^= state >> 7; state ^= state << 17
            return state
        }
    }

    @Test(arguments: [UInt64(0x1234_5678_9abc_def1), 0x0fed_cba9_8765_4321, 0x5555_aaaa_3333_cccc])
    func answersAndAttributionsMatch(seed: UInt64) {
        var random = Random(state: seed)
        let names = ["a.example", "b.example", "API.Example.com.", "cdn.example", "x.test", "", "Ünï.Example.", " ünï.example"]
        let addresses = (0..<12).map { "203.0.113.\($0)" } + ["2001:db8::1"]
        let scopes: [String?] = [nil, nil, "app", "tool", ""]
        var ours = HostNameCache(capacity: 16, lifetime: 50)
        var theirs = ReferenceHostNameCache(capacity: 16, lifetime: 50)
        var now = Date(timeIntervalSinceReferenceDate: 800_000_000)
        for step in 0..<20_000 {
            now.addTimeInterval(Double(Int.random(in: 0...3, using: &random)))
            let scope = scopes.randomElement(using: &random)!
            switch Int.random(in: 0..<4, using: &random) {
            case 0:
                let name = names.randomElement(using: &random)!
                let given = (0..<Int.random(in: 0...3, using: &random)).map { _ in addresses.randomElement(using: &random)! }
                ours.record(name: name, addresses: given, at: now, scope: scope)
                theirs.record(name: name, addresses: given, at: now, scope: scope)
                #expect(ours.count == theirs.count, "step \(step)")
            case 1:
                let address = addresses.randomElement(using: &random)!
                #expect(ours.name(for: address, at: now, scope: scope) == theirs.name(for: address, at: now, scope: scope), "step \(step)")
            case 2:
                let name = names.randomElement(using: &random)!
                #expect(ours.addresses(of: name, at: now, scope: scope) == theirs.addresses(of: name, at: now, scope: scope), "step \(step)")
            default:
                let claimed = Bool.random(using: &random) ? names.randomElement(using: &random) : nil
                let address = addresses.randomElement(using: &random)!
                let a = HostAttribution.resolve(claimed: claimed, address: address, names: ours, scope: scope, at: now)
                let b = ReferenceHostAttribution.resolve(claimed: claimed, address: address, names: theirs, scope: scope, at: now)
                #expect(a.primary == b.primary && a.alternative == b.alternative, "step \(step) \(String(describing: claimed)) \(address) \(String(describing: scope)) \(String(describing: a)) \(String(describing: b))")
            }
        }
    }

    @Test func aCopyKeepsItsOwnNames() {
        var first = HostNameCache()
        first.record(name: "a.example", addresses: ["192.0.2.1"])
        var second = first
        second.record(name: "b.example", addresses: ["192.0.2.1"], at: Date().addingTimeInterval(1))
        #expect(first.name(for: "192.0.2.1", at: Date().addingTimeInterval(2)) == "a.example")
        #expect(second.name(for: "192.0.2.1", at: Date().addingTimeInterval(2)) == "b.example")
    }
}
