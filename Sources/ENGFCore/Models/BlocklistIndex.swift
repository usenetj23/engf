import ENGFRust
import Foundation

public final class BlocklistIndex: @unchecked Sendable {
    private let index = engf_blocked_new()
    private let lists: [(id: UUID, entries: BlocklistEntries)]

    var hasNames: Bool { engf_blocked_holds(index, false) }
    var hasAddresses: Bool { engf_blocked_holds(index, true) }
    var isEmpty: Bool { !hasNames && !hasAddresses }

    public init(lists: [Blocklist]) {
        self.lists = lists.map { ($0.id, $0.entries) }
        for (number, list) in self.lists.enumerated() {
            guard let texts = list.entries.texts else { engf_blocked_add_list(index, nil); continue }
            texts.withHandle { engf_blocked_add_list(index, $0) }
            for position in list.entries.positions(of: .url) { addHost(of: list.entries[Int(position)].value, list: UInt32(number), entry: position) }
        }
        engf_blocked_finish(index)
    }

    deinit { engf_blocked_free(index) }

    private func addHost(of url: String, list: UInt32, entry: UInt32) {
        guard let host = URL(string: url)?.host else { return }
        let bare = host.hasPrefix("[") && host.hasSuffix("]") ? String(host.dropFirst().dropLast()) : host
        if let ip = IPAddress(bare) {
            engf_blocked_add_address(index, list, entry, ip.bytes, ip.bytes.count)
        } else {
            var name = DomainName.normalize(host)
            name.withUTF8 { engf_blocked_add_alias(index, list, entry, $0.baseAddress, $0.count) }
        }
    }

    func withHandle(_ body: (OpaquePointer) -> Void) { body(index) }

    func entry(_ entry: Int, of list: Int) -> String? {
        lists.indices.contains(list) && lists[list].entries.indices.contains(entry) ? lists[list].entries[entry].value : nil
    }

    public struct Hit: Sendable, Hashable {
        public var listID: UUID
        public var entry: String
        public var specificity: Specificity
    }

    static let aliasSpecificity = Specificity(serverRank: 3, serverDetail: 0, portRank: 0, appRank: 0, extras: 0)

    public func match(host: String?, ip: String?, places: [UUID: Int]? = nil) -> Hit? {
        var name = host.map(DomainName.normalize) ?? "", found = EngfFound()
        let address = ip.flatMap(IPAddress.init)?.bytes ?? []
        let numbers = places.map { places in lists.map { UInt32(clamping: places[$0.id] ?? .max) } }
        let isFound = name.withUTF8 { name in
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 1) { empty in
                empty.initialize(repeating: 0)
                let start = host == nil ? nil : name.baseAddress ?? UnsafePointer(empty.baseAddress)
                func ask(_ numbers: UnsafeBufferPointer<UInt32>?) -> Bool {
                    engf_blocked_best(index, start, name.count, address, address.count, numbers?.baseAddress, numbers?.count ?? 0, &found)
                }
                return numbers.map { $0.withUnsafeBufferPointer(ask) } ?? ask(nil)
            }
        }
        guard isFound, let kind = BlocklistEntryKind(code: found.kind), let entry = entry(Int(found.entry), of: Int(found.list)) else { return nil }
        let rank = switch kind { case .host, .ip, .url: 4; case .domain: 3; case .cidr: 2 }
        return Hit(listID: lists[Int(found.list)].id, entry: entry,
                   specificity: Specificity(serverRank: rank, serverDetail: Int(found.detail), portRank: 0, appRank: 0, extras: 0))
    }
}
