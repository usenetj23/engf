import ENGFRust
import Foundation

public final class BlocklistIndex: @unchecked Sendable {
    private let index = engf_blocked_new()
    private let lists: [(id: UUID, entries: BlocklistEntries)]
    private static let usualMatches = 8

    var isEmpty: Bool { engf_blocked_is_empty(index) }

    public init(lists: [Blocklist]) {
        self.lists = lists.map { ($0.id, $0.entries) }.filter { !$0.1.isEmpty }
        for (number, list) in self.lists.enumerated() {
            guard let texts = list.entries.texts else { continue }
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

    public struct Hit: Sendable, Hashable {
        public var listID: UUID
        public var entry: String
        public var specificity: Specificity
    }

    public func match(host: String?, ip: String?, where accepts: (Hit) -> Bool = { _ in true }, rank: ((Hit) -> Int)? = nil) -> Hit? {
        let address = ip.flatMap(IPAddress.init).flatMap { host != nil && SharedInfrastructure.isSharedAddress($0) ? nil : $0 }
        var best: Hit?
        find(host.map(DomainName.normalize) ?? "", address?.bytes ?? []) { found in
            for found in found {
                guard let hit = hit(found), accepts(hit) else { continue }
                if let current = best {
                    if let rank {
                        if rank(hit) >= rank(current) { continue }
                    } else if !(hit.specificity > current.specificity) {
                        continue
                    }
                }
                best = hit
            }
        }
        return best
    }

    private func find(_ name: String, _ address: [UInt8], _ use: (UnsafeBufferPointer<EngfFound>) -> Void) {
        var name = name
        name.withUTF8 { name in
            func ask(_ room: Int) -> Int {
                withUnsafeTemporaryAllocation(of: EngfFound.self, capacity: room) { buffer in
                    let count = engf_blocked_find(index, name.baseAddress, name.count, address, address.count, buffer.baseAddress, room)
                    if count <= room { use(UnsafeBufferPointer(rebasing: buffer[..<count])) }
                    return count
                }
            }
            let count = ask(Self.usualMatches)
            if count > Self.usualMatches { _ = ask(count) }
        }
    }

    private func hit(_ found: EngfFound) -> Hit? {
        guard lists.indices.contains(Int(found.list)), let kind = BlocklistEntryKind(code: found.kind) else { return nil }
        let list = lists[Int(found.list)]
        guard list.entries.indices.contains(Int(found.entry)) else { return nil }
        let rank = switch kind { case .host, .ip, .url: 4; case .domain: 3; case .cidr: 2 }
        return Hit(listID: list.id, entry: list.entries[Int(found.entry)].value,
                   specificity: Specificity(serverRank: rank, serverDetail: Int(found.detail), portRank: 0, appRank: 0, extras: 0))
    }
}
