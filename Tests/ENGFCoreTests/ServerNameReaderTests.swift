import Testing
@testable import ENGFCore

@Suite("Server name read in pieces") struct ServerNameReaderTests {
    static let record: [UInt8] = {
        func u16(_ n: Int) -> [UInt8] { [UInt8(n >> 8), UInt8(n & 0xff)] }
        let name = Array("blocked.tls-test.example".utf8)
        let sni = u16(0) + u16(name.count + 5) + u16(name.count + 3) + [0] + u16(name.count) + name
        let hello = [3, 3] + [UInt8](repeating: 7, count: 32) + [0] + u16(2) + u16(0x1301) + [1, 0] + u16(sni.count) + sni
        let handshake = [1, 0] + u16(hello.count) + hello
        return [0x16, 3, 1] + u16(handshake.count) + handshake
    }()

    @Test func theRestAfterTheHeaderCompletesTheRecord() {
        var reader = ServerNameReader()
        #expect(reader.read(Array(Self.record.prefix(5)), at: 0) == .needsBytes(Self.record.count))
        #expect(reader.read(Array(Self.record.dropFirst(5)), at: 5) == .name("blocked.tls-test.example"))
    }

    @Test func theRecordFromItsStartAgainReadsTheSame() {
        var reader = ServerNameReader()
        _ = reader.read(Array(Self.record.prefix(5)), at: 0)
        #expect(reader.read(Self.record, at: 0) == .name("blocked.tls-test.example"))
    }

    @Test func aGapSaysNothing() {
        var reader = ServerNameReader()
        _ = reader.read(Array(Self.record.prefix(5)), at: 0)
        #expect(reader.read(Array(Self.record.dropFirst(9)), at: 9) == .none)
    }
}
