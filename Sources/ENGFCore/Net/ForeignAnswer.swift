import ENGFRust
import Foundation

enum ForeignAnswer: UInt8 {
    case abuseIPDB, otx, virusTotal, openCTI, virusTotalReport, shodan, internetDB, shodanRefusal, censys, urlscan, sans, tranco
    case chat, anthropicChat, hostedModels, localModels, writtenJSON

    func read<T>(_ data: Data, about: String = "", _ make: (inout WireReader) -> T?) -> T? {
        var about = about
        let read = about.withUTF8 { about in
            data.withUnsafeBytes { raw in
                let bytes = raw.bindMemory(to: UInt8.self)
                return WireReader.filled(room: min(bytes.count, 1 << 16) + 256) {
                    engf_answer_read(rawValue, bytes.baseAddress, bytes.count, about.baseAddress, about.count, $0, $1)
                }
            }
        }
        guard !read.isEmpty else { return nil }
        var reader = WireReader(read)
        return make(&reader)
    }

    func read(_ data: Data) -> [String]? { read(data) { $0.list { $0.text() } } }
}

extension WireReader {
    mutating func optional<T>(_ read: (inout WireReader) -> T?) -> T?? { flag().flatMap { $0 ? read(&self).map(Optional.some) : .some(nil) } }
    mutating func whole() -> Int? { number() }
    mutating func optionalWhole() -> Int?? { optional { $0.whole() } }
    mutating func texts() -> [String]? { list { $0.text() } }
}
