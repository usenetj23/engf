import ENGFRust
import Foundation
import os

public final class RuleList: Sendable {
    public let count: Int
    nonisolated(unsafe) private let list: OpaquePointer?

    public init(_ rules: [Rule], appGroups: [AppGroup] = []) {
        let places = RuleCore.Places(appGroups: RuleCore.numbered(appGroups.map(\.id)))
        var tags: [String: [UInt32]] = [:]
        for (place, group) in appGroups.enumerated() { for tag in group.tags { tags[tag, default: []].append(UInt32(place)) } }
        var w = RuleWire(reserving: 1_024 + rules.count * 160)
        w.list(appGroups) { $0.appGroup($1, schedule: nil, places) }
        w.list(rules) { $0.rule($1, places, tags: tags, position: nil) }
        count = rules.count
        list = w.bytes.withUnsafeBufferPointer { engf_engine_list_new($0.baseAddress, $0.count) }
        if list == nil { Logger(subsystem: FilterIPC.extensionBundleID, category: "rules").fault("The Rust library did not take the list of rules") }
    }

    deinit { engf_engine_list_free(list) }

    public func naming(_ app: AppIdentity) -> [Int] { places(about: app, engf_engine_list_naming) }

    public func reaching(_ app: AppIdentity) -> [Int] { places(about: app, engf_engine_list_reaching) }

    public func counts(naming apps: [AppIdentity]) -> [Int] {
        var w = RuleWire(reserving: 4 + apps.count * 256)
        w.list(apps) { w, app in
            var one = RuleWire(reserving: 256)
            one.app(app)
            w.raw(one.bytes)
        }
        var counts = [UInt32](repeating: 0, count: apps.count)
        _ = engf_engine_list_counts(list, w.bytes, w.bytes.count, &counts, counts.count)
        return counts.map(Int.init)
    }

    func precedence() -> (order: [Int], lists: Int) {
        guard list != nil else { return (Array(0..<count), count) }
        var order = [UInt32](repeating: 0, count: count)
        let lists = engf_engine_list_precedence(list, &order, count)
        return (order.map(Int.init), min(lists, count))
    }

    private func places(about app: AppIdentity, _ ask: (OpaquePointer?, UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<UInt32>?, Int) -> Int) -> [Int] {
        var w = RuleWire(reserving: 256)
        w.app(app)
        return [UInt32](unsafeUninitializedCapacity: count) { $1 = min(count, ask(list, w.bytes, w.bytes.count, $0.baseAddress, count)) }.map(Int.init)
    }
}
