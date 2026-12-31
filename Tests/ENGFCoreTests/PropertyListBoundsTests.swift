import Foundation
import Testing
@testable import ENGFCore

@Suite("Property list bounds") struct PropertyListBoundsTests {
    enum Object {
        case text(String), list([Int]), dictionary([(Int, Int)])
    }

    static func binary(_ objects: [Object]) -> Data {
        func head(_ kind: UInt8, _ count: Int) -> [UInt8] {
            count < 15 ? [kind | UInt8(count)] : [kind | 0x0F, 0x12] + withUnsafeBytes(of: UInt32(count).bigEndian, Array.init)
        }
        func place(_ index: Int) -> [UInt8] { withUnsafeBytes(of: UInt16(index).bigEndian, Array.init) }
        var bytes = Array("bplist00".utf8), offsets: [Int] = []
        for object in objects {
            offsets.append(bytes.count)
            switch object {
            case .text(let text): bytes += head(0x50, text.utf8.count) + Array(text.utf8)
            case .list(let items): bytes += head(0xA0, items.count) + items.flatMap(place)
            case .dictionary(let members): bytes += head(0xD0, members.count) + members.flatMap { place($0.0) } + members.flatMap { place($0.1) }
            }
        }
        let table = bytes.count
        for offset in offsets { bytes += withUnsafeBytes(of: UInt32(offset).bigEndian, Array.init) }
        bytes += [0, 0, 0, 0, 0, 0, 4, 2]
        for number in [objects.count, 0, table] { bytes += withUnsafeBytes(of: UInt64(number).bigEndian, Array.init) }
        return Data(bytes)
    }

    static func doubling(_ levels: Int, from first: Int) -> [Object] {
        (0..<levels).map { .list([first + $0 + 1, first + $0 + 1]) } + [.text("x")]
    }

    private static func policy(_ key: String, _ rest: [Object]) -> Data {
        binary([.dictionary([(1, 2)]), .text("PayloadContent"), .list([3]), .dictionary([(4, 5), (6, 7)]), .text("PayloadType"), .text(ManagementPolicy.payloadType), .text(key)] + rest)
    }

    @Test(.timeLimit(.minutes(5)), arguments: ["Later", "BlocklistURLs", "DNSBlockedSuffixes", "DefaultMode"])
    func aValueReferredToOverAndOverIsOnlyNamed(key: String) throws {
        let doubled = try ManagementPolicy.read(Self.policy(key, Self.doubling(60, from: 7)))
        #expect(doubled.policy == ManagementPolicy() && doubled.ignored == [key])
        let repeated = try ManagementPolicy.read(Self.policy(key, [.list(Array(repeating: 8, count: 2_000)), .text(String(repeating: "a", count: 400_000))]))
        #expect(repeated.policy == ManagementPolicy() && repeated.ignored == [key])
    }

    @Test(.timeLimit(.minutes(5))) func aPayloadThatIsThereOverAndOverIsLookedAtOnly() throws {
        let names = 5_000, first = 8
        var objects: [Object] = [.dictionary([(1, 2)]), .text("PayloadContent"), .list(Array(repeating: 3, count: 60_000) + [4])]
        objects.append(.dictionary((0..<names).map { (first + $0, 5) }))
        objects += [.dictionary([(6, 7)]), .text("x"), .text("PayloadType"), .text(ManagementPolicy.payloadType)]
        objects += (0..<names).map { .text("key\($0)") }
        #expect(try ManagementPolicy.read(Self.binary(objects)).ignored.isEmpty)
    }

    @Test func deepUnknownKeysAreNamedAndLongListsAreTaken() throws {
        var deep: Any = "x"
        for _ in 0..<200 { deep = [deep] }
        let names = (0..<20_000).map { "n\($0).example" }
        func read(_ keys: [String: Any]) throws -> (policy: ManagementPolicy, ignored: [String]) {
            let payload = keys.merging(["PayloadType": ManagementPolicy.payloadType]) { $1 }
            return try ManagementPolicy.read(PropertyListSerialization.data(fromPropertyList: ["PayloadContent": [payload]], format: .binary, options: 0))
        }
        let many = try read(["Later": deep, "At": Date(), "DefaultMode": "silentDeny", "DNSBlockedSuffixes": names])
        #expect(many.ignored == ["At", "Later"] && many.policy.defaultMode == .silentDeny && many.policy.dnsBlockedSuffixes == names)
        let beside = try read(["A": Array(repeating: 1, count: 90_000), "DNSBlockedSuffixes": names])
        #expect(beside.ignored == ["A"] && beside.policy.dnsBlockedSuffixes == names)
        let half = [String(repeating: "a", count: 600_000)]
        #expect(try read(["BlocklistURLs": half, "DNSBlockedSuffixes": half]).ignored.contains("DNSBlockedSuffixes"))
        #expect(try read(["DefaultMode": Data([1])]).ignored == ["DefaultMode"])
    }

    @Test(.timeLimit(.minutes(5))) func managedSettingsAreMeasuredBeforeTheyAreWrittenOut() throws {
        func check(_ objects: [Object]) throws -> Result<ManagedSettings, ManagedRefusal> {
            let list = try PropertyListSerialization.propertyList(from: Self.binary(objects), format: nil)
            return ManagedSettings.check(try #require(list as? [String: Any]))
        }
        let tooLarge = Result<ManagedSettings, ManagedRefusal>.failure(ManagedRefusal(reason: ManagedSettings.unusableSize))
        #expect(try check([.dictionary([(1, 2)]), .text("PayloadX")] + Self.doubling(60, from: 2)) == tooLarge)
        #expect(try check([.dictionary([(1, 2)]), .text("PayloadX"), .list(Array(repeating: 3, count: 2_000)), .text(String(repeating: "a", count: 400_000))]) == tooLarge)
        #expect(try check([.dictionary([(1, 2)]), .text("PayloadX"), .list([3, 3, 3]), .dictionary([(4, 5)]), .text(String(repeating: "k", count: 400_000)), .text("v")]) == tooLarge)
        #expect(try check([.dictionary([(1, 2)]), .text("PayloadX"), .list([3, 3]), .text(String(repeating: "a", count: 400_000))]) == .success(ManagedSettings()))
    }

    @Test func boundsAreExact() {
        let bounds = PropertyListBounds(values: 3, bytes: 4, depth: 1)
        #expect(bounds.after(["ab", "cd"]).map { [$0.values, $0.bytes] } == [0, 0])
        #expect(bounds.after(["ab", "cde"]) == nil && bounds.after([1, 2, 3]) == nil && bounds.after([["x"]]) == nil && bounds.after("éé") != nil && bounds.after("ééé") == nil)
        #expect(bounds.after(["ab": "cd"]) != nil && bounds.after(["abc": "cd"]) == nil && bounds.after(Data(count: 5)) == nil && bounds.after(true) != nil)
    }
}
