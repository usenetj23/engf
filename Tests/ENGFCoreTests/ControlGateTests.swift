@testable import ENGFCore
import Foundation
import Testing

@Suite("Control gate") struct ControlGateTests {
    private func refusal(_ line: String, _ origin: ControlGate.Origin = .commandLine, mayChange: Bool = false, mayAsk: Bool = false, isLocked: Bool = false,
                         isHidden: Bool = false) throws -> String? {
        let request = try #require(ControlRequest(arguments: line.split(separator: " ").map(String.init)))
        return ControlGate(mayChange: mayChange, mayAsk: mayAsk, isLocked: isLocked, isHidden: isHidden).refusal(of: request, by: origin)
            .map { "\($0.exit) \($0.message.prefix(20))" }
    }

    @Test func eachFactOfTheAppCounts() throws {
        #expect(try refusal("mode set deny", mayAsk: true) == "77 Turn on “engfctl may")
        #expect(try refusal("mode set deny", mayChange: true) == nil)
        #expect(try refusal("mode set deny", mayChange: true, isLocked: true) == "77 eNGF settings are lo")
        #expect(try refusal("mode set deny", mayChange: true, isLocked: true, isHidden: true) == "77 eNGF is locked")
        #expect(try refusal("log", mayChange: true, isHidden: true) == "77 eNGF is locked" && refusal("log", mayChange: true, isLocked: true) == nil)
        #expect(try refusal("rules delete x", .aiApp, mayChange: true) == "77 Turn on “AI apps may")
        #expect(try refusal("rules delete x", .aiApp, mayAsk: true) == nil && refusal("mode set deny", .aiApp, mayAsk: true) == "64 That is not a comman")
        #expect(try refusal("lockdown on", isLocked: true, isHidden: true) == nil && refusal("lockdown off") != nil)
        var broken = try #require(ControlRequest(arguments: ["rules", "delete", "x"]))
        broken.call?.arguments = []
        #expect(ControlGate(mayChange: true, mayAsk: true, isLocked: false, isHidden: false).refusal(of: broken, by: .commandLine)?.exit == ControlExit.usage)
    }

    @Test func aThingIsFoundAndTheAuditKeepsTheWords() throws {
        let ids = ["ABCDEF01-0000-0000-0000-000000000001", "ABCDEF01-0000-0000-0000-000000000002"].compactMap(UUID.init(uuidString:))
        func find(_ text: String, named: Int? = nil) -> ControlCall.Found { ControlCall.find(text, among: ids.enumerated().map { ($1, $0 == named) }) }
        #expect(find("Work", named: 1) == .one(1) && find("Work") == .none && find("abcdef") == .several && find(ids[1].uuidString.lowercased()) == .one(1))
        let call = try #require(ControlRequest(arguments: ["rules", "edit", "abc", "--name", "x", "--enabled", "off"])?.call)
        #expect(call.auditDetail(file: nil) == "abc enabled=off name=x" && call.auditDetail(file: 12) == "abc enabled=off name=x file 12 bytes")
    }

    @Test func aBrokenAnswerIsNoPlace() {
        let here = [(id: UUID(), isNamed: true)]
        for place in [UInt32(1), .max] {
            let answer = RuleWire.written { $0.number(UInt8(0)); $0.number(place) }.bytes
            ControlLibrary.$stands.withValue({ _ in answer }) { #expect(ControlCall.find("x", among: here) == .none) }
        }
        ControlLibrary.$stands.withValue({ _ in [] }) { #expect(ControlCall.find("x", among: here) == .none) }
    }

    @Test func everySettingHasItsPlace() throws {
        #expect(ControlSetting.all.count == 26 && ControlSetting.named("alert-timeout")?.rangeText == "10 to 600")
        #expect(RuleEngine.Configuration.alertTimeouts == 10...600)
        for setting in ControlSetting.all where setting.isWritable {
            let others = ControlSetting.all.filter { $0.name != setting.name }
            for text in setting.rangeText == "on or off" ? ["on", "off"] : ["77", "99"] {
                let changed = try setting.applying(text, to: AppSettings()).get()
                #expect(setting.value(in: changed) == (Int64(text).map { .number($0) } ?? .flag(text == "on")), "\(setting.name)")
                #expect(others.allSatisfy { $0.value(in: changed) == $0.value(in: AppSettings()) }, "\(setting.name)")
            }
        }
    }
}
