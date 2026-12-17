import ENGFRust

public final class WordList: @unchecked Sendable {
    private let words = engf_words_new()

    public init(_ list: [String]) {
        for var word in list { word.withUTF8 { engf_words_add(words, $0.baseAddress, $0.count) } }
    }

    deinit { engf_words_free(words) }

    public func isIn(_ text: String) -> Bool {
        var text = text
        return text.withUTF8 { engf_words_in(words, $0.baseAddress, $0.count) }
    }
}

public final class DomainList: @unchecked Sendable {
    let domains = engf_domains_new()

    public convenience init(_ list: [String]) { self.init(list.enumerated().map { ($1, $0) }) }

    public init(_ list: [(domain: String, number: Int)]) {
        for (domain, number) in list {
            var domain = domain
            domain.withUTF8 { engf_domains_add(domains, $0.baseAddress, $0.count, UInt32(number)) }
        }
    }

    deinit { engf_domains_free(domains) }

    public func number(of host: String) -> Int? {
        var host = host
        let found = host.withUTF8 { engf_domains_find(domains, $0.baseAddress, $0.count) }
        return found == .max ? nil : Int(found)
    }

    public func contains(_ host: String) -> Bool { number(of: host) != nil }
}
