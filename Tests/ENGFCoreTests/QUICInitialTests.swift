import CommonCrypto
import CryptoKit
import Foundation
import Testing
@testable import ENGFCore

@Suite("Server names read from QUIC") struct QUICInitialTests {
    @Test(arguments: [Self.v1, Self.v2]) func readsTheNameInThePacketOfTheStandard(hex: String) {
        var reader = ServerNameReader()
        #expect(reader.read(datagram: Self.bytes(hex)) == .name("example.com"))
    }

    @Test func aHelloOverTwoDatagramsIsRead() {
        let hello = Array(ServerNameSnifferTests.hello("ads.example.com").dropFirst(5)), first: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        let start = Self.packet(number: 0, key: first, id: first, frames: Self.crypto(40, Array(hello.dropFirst(40))))
        let rest = Self.packet(number: 1, key: first, id: [9, 9], frames: Self.crypto(0, Array(hello.prefix(40))))
        var reader = ServerNameReader()
        #expect(reader.read(datagram: start) == .needsBytes(1))
        let before = reader
        #expect(reader.read(datagram: [0x40, 1, 2, 3]) == .needsBytes(1))
        #expect(reader.read(datagram: rest) == .name("ads.example.com"))
        var other = ServerNameReader()
        #expect(other.read(datagram: start + rest) == .name("ads.example.com"))
        var copy = before
        #expect(copy.read(datagram: rest) == .name("ads.example.com"))
    }

    @Test func aConnectionThatBeginsAgainIsRead() {
        let hello = Array(ServerNameSnifferTests.hello("ads.example.com").dropFirst(5)), first: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8], new: [UInt8] = [7, 7, 7, 7]
        var reader = ServerNameReader()
        #expect(reader.read(datagram: Self.packet(number: 0, key: first, id: first, frames: Self.crypto(0, Array(hello.prefix(40))))) == .needsBytes(1))
        #expect(reader.read(datagram: Self.packet(number: 1, key: new, id: new, frames: Self.crypto(0, hello))) == .name("ads.example.com"))
    }

    @Test func anythingElseHasNoName() {
        var broken = Self.bytes(Self.v1)
        broken[600] ^= 1
        for datagram in [[], [0], Array("GET /".utf8), broken, Array(Self.bytes(Self.v1).prefix(900)), [UInt8](repeating: 0xc3, count: 1_200)] {
            var reader = ServerNameReader()
            for _ in 0..<7 { #expect(reader.read(datagram: datagram) == .needsBytes(1)) }
            #expect(reader.read(datagram: datagram) == .none, "it ends")
        }
    }

    @Test func whatComesBeforeTheHelloHidesNothing() {
        let hello = Array(ServerNameSnifferTests.hello("ads.example.com").dropFirst(5)), id: [UInt8] = [1, 2, 3, 4, 5, 6, 7, 8]
        var reader = ServerNameReader()
        #expect(reader.read(datagram: [0, 1, 2]) == .needsBytes(1))
        #expect(reader.read(datagram: Self.packet(number: 0, key: id, id: id, frames: Self.crypto(0, hello))) == .name("ads.example.com"))
    }

    private static func crypto(_ at: Int, _ data: [UInt8]) -> [UInt8] {
        func number(_ value: Int) -> [UInt8] { [0x40 | UInt8(value >> 8), UInt8(value & 0xff)] }
        return [6] + number(at) + number(data.count) + data
    }

    private static func packet(number: UInt8, key id: [UInt8], id destination: [UInt8], frames: [UInt8]) -> [UInt8] {
        func expand(_ secret: some ContiguousBytes, _ label: String, _ count: Int) -> SymmetricKey {
            let name = Array("tls13 \(label)".utf8)
            return HKDF<SHA256>.expand(pseudoRandomKey: secret, info: [0, UInt8(count), UInt8(name.count)] + name + [0], outputByteCount: count)
        }
        let salt = bytes("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
        let client = expand(HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: id), salt: salt), "client in", 32)
        var nonce = expand(client, "quic iv", 12).withUnsafeBytes { Array($0) }
        nonce[11] ^= number
        let length = 2 + frames.count + 16
        var header: [UInt8] = [0xc1, 0, 0, 0, 1, UInt8(destination.count)] + destination + [0, 0, 0x40 | UInt8(length >> 8), UInt8(length & 0xff)]
        let start = header.count
        header += [0, number]
        let box = try! AES.GCM.seal(frames, using: expand(client, "quic key", 16), nonce: .init(data: nonce), authenticating: header)
        var packet = header + box.ciphertext + box.tag
        var hidden = [UInt8](repeating: 0, count: 16), moved = 0
        let mask = expand(client, "quic hp", 16).withUnsafeBytes { Array($0) }, sample = Array(packet[(start + 4)..<(start + 20)])
        CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionECBMode), mask, 16, nil, sample, 16, &hidden, 16, &moved)
        packet[0] ^= hidden[0] & 0x0f
        packet[start] ^= hidden[1]
        packet[start + 1] ^= hidden[2]
        return packet
    }

    private static func bytes(_ hex: String) -> [UInt8] {
        let digits = Array(hex.utf8)
        return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)! }
    }

    private static let v1 =
        "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f6330" +
        "0099f3991c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6" +
        "005f80fcb7df621230c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5457afd84d05dfffdb20392844ae812154682e9cf" +
        "012f9021a6f0be17ddd0c2084dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec4e15daf8500a6ef69ec4e3feb6b1d98e" +
        "610ac8b7ec3faf6ad760b7bad1db4ba3485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db059ae0648db2f64264ed5e39" +
        "be2e20d82df566da8dd5998ccabdae053060ae6c7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f89937f5a67258bf63" +
        "ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c7468449a13" +
        "d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663ac69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00" +
        "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699d" +
        "bfe5896425c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c" +
        "1f28ff18f58891ffef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198e3fc433f9f2541010ae17c1bf202580f6047472f" +
        "b36857fe843b19f5984009ddc324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73203a4a13e96f5432ec0fd4a1ee65accd" +
        "d5e3904df54c1da510b0ff20dcc0c77fcb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450efc60ac47683d7b8d0f811365" +
        "565fd98c4c8eb936bcab8d069fc33bd801b03adea2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e72404790a2181014f3b94a" +
        "4e97d117b438130368cc39dbb2d198065ae3986547926cd2162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f440591f35" +
        "5e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca06948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e" +
        "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263f" +
        "f8f0940054da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab760d58a606654f9f4400e8b38591356fbf6425aca26dc852" +
        "44259ff2b19c41b9f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4056df31bd267b6b90a079831aaf579be0a390131" +
        "37aac6d404f518cfd46840647e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241e221af44860018ab0856972e194cd934"

    private static let v2 =
        "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf90338" +
        "8e99ad049f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4" +
        "f03b55545243cf1a12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500cb9122faa9f1df66c392079a1b40f0de1c605419" +
        "6a11cbea40afb6ef5253cd6818f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff3312ae50b187c1433c0f028edcc4c2838b" +
        "6a9bfc226ca4b4530e7a4ccee1bfa2a3d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd6f7521a3f6c7d5dd3ec9b3f2" +
        "33773d4b46d23cc375eb198c63301c21801f6520bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045636e7c0c0fe4eb0f" +
        "697545460c806910d2c355f1d253bc9d2452aaa549e27a1fac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c1216ccce2d" +
        "0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e54df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4" +
        "fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab55" +
        "89329de714d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff99c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c44" +
        "6151adfeceb51b91abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd80bf4dc8b52a0ba031758022eb025cdd770b44d6" +
        "d6cf0670f4e990b22347a7db848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18d703dd84045a274ae8bfa73379661388" +
        "d6991fe39b0d93debb41700b41f90a15c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc7e27a096d37a1a86952ec71b" +
        "d89a3e9a30a2a26162984d7740f81193e8238e61f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e7071010d3f270121b493c" +
        "e85054ef58bada42310138fe081adb04e2bd901f2f13458b3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e06ebfde2" +
        "06bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1" +
        "34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59" +
        "d85a44dd5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e38d209d0fa6536d27a5d6fbb17641cde27525d61093f1b280" +
        "72d111b2b4ae5f89d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b536f4c4938ae79324dc402894b44faf8afbab35282" +
        "ab659d13c93f70412e85cb199a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96ba18b2faa745b6fe189cf772a9f84cbfc"
}
