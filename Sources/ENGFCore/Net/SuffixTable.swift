import ENGFRust

final class SuffixTable: @unchecked Sendable {
    private let table = engf_suffixes_new()
    private(set) var count = 0

    deinit { engf_suffixes_free(table) }

    func add(_ name: String, number: UInt16) {
        func add(_ name: String) -> Int32 {
            var name = name
            return name.withUTF8 { engf_suffixes_add(table, $0.baseAddress, $0.count, number) }
        }
        var added = add(name)
        if added < 0 { added = add(DomainName.normalize(name)) }
        if added > 0 { count += 1 }
    }

    func finish() { engf_suffixes_shrink(table) }

    func find(_ host: String) -> (name: String, number: Int)? {
        guard count > 0 else { return nil }
        var host = host, number: UInt16 = 0
        let length = host.withUTF8 { engf_suffixes_find(table, $0.baseAddress, $0.count, &number) }
        return length > 0 ? (String(host.utf8.suffix(length)) ?? "", Int(number)) : nil
    }
}
