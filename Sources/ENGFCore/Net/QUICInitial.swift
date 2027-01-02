import CommonCrypto
import CryptoKit
import ENGFRust
import Foundation

struct QUICNameReader: Sendable {
    private final class Storage: @unchecked Sendable {
        let reader: OpaquePointer
        init(_ reader: OpaquePointer) { self.reader = reader }
        deinit { engf_quic_hello_free(reader) }
    }

    private struct Keys {
        let key: SymmetricKey, iv: [UInt8], mask: [UInt8]

        init(id: ArraySlice<UInt8>, isV2: Bool) {
            let salt: [UInt8] = isV2
                ? [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9]
                : [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a]
            let initial = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: id), salt: salt)
            let client = Self.expand(initial, "client in", 32), prefix = isV2 ? "quicv2 " : "quic "
            key = Self.expand(client, prefix + "key", 16)
            iv = Self.expand(client, prefix + "iv", 12).withUnsafeBytes { Array($0) }
            mask = Self.expand(client, prefix + "hp", 16).withUnsafeBytes { Array($0) }
        }

        private static func expand(_ secret: some ContiguousBytes, _ label: String, _ count: Int) -> SymmetricKey {
            let name = Array("tls13 \(label)".utf8)
            return HKDF<SHA256>.expand(pseudoRandomKey: secret, info: [0, UInt8(count), UInt8(name.count)] + name + [0], outputByteCount: count)
        }

        func open(_ datagram: [UInt8], from start: Int, _ packet: EngfQuicInitial) -> Data? {
            var hidden = [UInt8](repeating: 0, count: 16), moved = 0
            let sample = Array(datagram[(packet.number + 4)..<(packet.number + 20)])
            guard CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), mask, mask.count, nil,
                          sample, sample.count, &hidden, hidden.count, &moved) == kCCSuccess, moved == 16 else { return nil }
            var header = Array(datagram[start..<packet.number])
            header[0] ^= hidden[0] & 0x0f
            let length = Int(header[0] & 3) + 1
            var nonce = iv
            for place in 0..<length {
                let byte = datagram[packet.number + place] ^ hidden[1 + place]
                header.append(byte)
                nonce[nonce.count - length + place] ^= byte
            }
            let sealed = datagram[(packet.number + length)..<packet.end]
            guard let nonce = try? AES.GCM.Nonce(data: nonce),
                  let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: sealed.dropLast(16), tag: sealed.suffix(16)) else { return nil }
            return try? AES.GCM.open(box, using: key, authenticating: header)
        }
    }

    private var storage = Storage(engf_quic_hello_new())
    private var keys: Keys?
    private static let mostDatagrams = 8, mostPackets = 8
    private var datagrams = 0

    mutating func read(_ datagram: [UInt8]) -> ServerNameSniffer.Result {
        if !isKnownUniquelyReferenced(&storage) { storage = Storage(engf_quic_hello_copy(storage.reader)) }
        datagrams += 1
        var result: ServerNameSniffer.Result = datagrams < Self.mostDatagrams ? .needsBytes(1) : .none
        var at = 0, packets = 0, packet = EngfQuicInitial()
        while at < datagram.count, packets < Self.mostPackets, engf_quic_initial(datagram, datagram.count, at, &packet) {
            defer { (at, packets) = (packet.end, packets + 1) }
            guard let frames = open(datagram, from: at, packet) else { continue }
            result = ServerNameSniffer.result { out, room in
                frames.withUnsafeBytes { engf_quic_hello_read(storage.reader, $0.bindMemory(to: UInt8.self).baseAddress, $0.count, out, room) }
            }
            guard case .needsBytes = result else { return result }
            if datagrams >= Self.mostDatagrams { result = .none }
        }
        return result
    }

    private mutating func open(_ datagram: [UInt8], from start: Int, _ packet: EngfQuicInitial) -> Data? {
        if let frames = keys?.open(datagram, from: start, packet) { return frames }
        let own = Keys(id: datagram[packet.id..<(packet.id + packet.id_length)], isV2: packet.is_v2)
        guard let frames = own.open(datagram, from: start, packet) else { return nil }
        keys = own
        return frames
    }
}
