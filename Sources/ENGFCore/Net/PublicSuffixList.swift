import ENGFRust
import Foundation
import os

public final class PublicSuffixList: @unchecked Sendable {
    let rules = engf_public_suffixes_new()

    public var count: Int { engf_public_suffixes_count(rules) }
    public var isEmpty: Bool { count == 0 }

    public init(text: String) {
        var text = text
        text.withUTF8 { text in
            for line in text.split(whereSeparator: { $0 == UInt8(ascii: "\n") }) where !engf_public_suffixes_add(rules, line.baseAddress(in: text), line.count) {
                addInternational(String(decoding: line, as: UTF8.self))
            }
        }
    }

    public convenience init(url: URL) throws { self.init(text: try String(contentsOf: url, encoding: .utf8)) }

    deinit { engf_public_suffixes_free(rules) }

    private func addInternational(_ line: String) {
        guard var rule = line.split(whereSeparator: \.isWhitespace).first else { return }
        let mark = rule.hasPrefix("!") ? "!" : rule.hasPrefix("*.") ? "*." : ""
        rule.removeFirst(mark.count)
        var components = URLComponents()
        components.host = rule.lowercased()
        guard let ascii = components.encodedHost, ascii.utf8.allSatisfy({ $0 < 0x80 }) else { return }
        var name = mark + ascii
        _ = name.withUTF8 { engf_public_suffixes_add(rules, $0.baseAddress, $0.count) }
    }

    public func registrableDomain(of host: String) -> String { registrable(host, byListAlone: true) }

    func registrable(_ host: String, byListAlone: Bool) -> String {
        var host = host
        let length = host.withUTF8 { engf_registrable(rules, $0.baseAddress, $0.count, byListAlone) }
        return length == host.utf8.count ? host : String(host.utf8.suffix(length)) ?? host
    }
}

private extension Slice<UnsafeBufferPointer<UInt8>> {
    func baseAddress(in whole: UnsafeBufferPointer<UInt8>) -> UnsafePointer<UInt8>? { whole.baseAddress.map { $0 + startIndex } }
}

extension DomainName {
    static let installedList = OSAllocatedUnfairLock(initialState: PublicSuffixList(text: ""))

    public static func install(publicSuffixList list: PublicSuffixList?) {
        installedList.withLock { $0 = list ?? PublicSuffixList(text: "") }
    }
}
