import Foundation
import Testing
@testable import ENGFCore

@Suite struct BlocklistContentStoreTests {
    private let folder = FileManager.default.temporaryDirectory.appendingPathComponent("lists-\(UUID().uuidString)")
    private static func list(_ name: String) -> Blocklist {
        Blocklist(name: name, source: .builtIn(version: 1), entries: BlocklistEntries(["ads.example", "b.example", "10.0.0.0/8"].compactMap(BlocklistEntry.init)), updatedAt: Date(timeIntervalSinceReferenceDate: 5))
    }
    private static func update(_ lists: [Blocklist]) -> ConfigurationUpdate {
        var shipping = BlocklistShipping()
        return shipping.update(for: FilterConfiguration(blocklists: lists))
    }
    private func file(_ list: Blocklist) -> URL { folder.appendingPathComponent("\(list.id.uuidString).json") }
    private var files: Int { (try? FileManager.default.contentsOfDirectory(atPath: folder.path))?.count ?? 0 }

    @Test func aDamagedFileIsToldAndTheOthersBlock() throws {
        defer { try? FileManager.default.removeItem(at: folder) }
        let lists = ["Whole", "Cut", "Partial"].map(Self.list), slim = Self.update(lists).configuration
        #expect(BlocklistContentStore(directory: folder).merge(Self.update(lists)) != nil)
        try Data(Data(contentsOf: file(lists[1])).dropLast(9)).write(to: file(lists[1]))
        let partial = try String(contentsOf: file(lists[2]), encoding: .utf8)
        try partial.replacingOccurrences(of: "\"b.example\",", with: "").write(to: file(lists[2]), atomically: true, encoding: .utf8)

        let store = BlocklistContentStore(directory: folder), found = store.fill(slim)
        #expect(found.blocklists.map(\.entries.count) == [3, 0, 2])
        let fault = try #require(store.storageFault(in: found)), reason = Localization.inEnglish { fault.reason.components(separatedBy: "; ").map(shown) }
        #expect(fault.kind == .blocklistsMissing)
        #expect(reason == ["no stored entries for Cut, blocking nothing until eNGF sends them again", "only some of the stored entries of Partial are left, the others block nothing until eNGF sends them again"])
        #expect(store.merge(ConfigurationUpdate(configuration: slim, contents: [])) == nil)
        #expect(store.merge(Self.update(lists))?.blocklists == lists && store.storageFault(in: found) == nil)
        #expect(BlocklistContentStore(directory: folder).fill(slim).blocklists == lists)
    }

    @Test func afterAnUninstallNothingIsWrittenUntilTheNextUpdate() {
        defer { try? FileManager.default.removeItem(at: folder) }
        let lists = [Self.list("L")], slim = Self.update(lists).configuration, store = BlocklistContentStore(directory: folder)
        #expect(store.merge(Self.update(lists)) != nil && files == 1)
        store.forgetAll()
        try? FileManager.default.removeItem(at: folder)
        let found = store.fill(slim)
        #expect(found.blocklists[0].entries.isEmpty && store.storageFault(in: found)?.kind == .blocklistsMissing)
        #expect(store.fill(FilterConfiguration(blocklists: lists)).blocklists == lists && files == 0)
        #expect(store.merge(ConfigurationUpdate(configuration: slim, contents: []))?.blocklists == lists && files == 1)
    }

    @Test func twoListsWithOneID() {
        var other = Self.list("Other"); let first = Self.list("First")
        other.id = first.id
        for isLater in [false, true] {
            other.updatedAt = first.updatedAt + (isLater ? 1 : 0)
            let update = Self.update([first, other])
            #expect(BlocklistContentStore(directory: nil).merge(update)?.blocklists == ReferenceContentStore(directory: nil).merge(update)?.blocklists, "\(isLater)")
        }
    }
}
