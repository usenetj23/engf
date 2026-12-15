import Foundation
import Testing
@testable import ENGFCore

@Suite("Protocol identification")
struct ProtocolIdentifierTests {
    private func ascii(_ text: String) -> [UInt8] { Array(text.utf8) }

    private func kind(_ bytes: [UInt8], outbound: Bool = true, datagram: Bool = false) -> ApplicationProtocol? {
        guard case .identified(let found) = ProtocolIdentifier.identify(bytes, outbound: outbound, datagram: datagram) else { return nil }
        return found.kind
    }

    private func found(_ bytes: [UInt8], outbound: Bool = true) -> IdentifiedProtocol? {
        guard case .identified(let found) = ProtocolIdentifier.identify(bytes, outbound: outbound, datagram: false) else { return nil }
        return found
    }

    @Test("A TLS 1.3 ClientHello gives the version, the first ALPN and the server name")
    func tlsClientHello() throws {
        let hello = try #require(found(TlsFingerprintTests.hello13))
        #expect(hello.kind == .tls)
        #expect(hello.detail == "1.3, h3")
        #expect(hello.serverName == "c2.adversary.org")
        #expect(hello.title == "TLS (1.3, h3)")
    }

    @Test("A ServerHello is TLS with the version the server chose")
    func tlsServerHello() {
        #expect(found(TlsFingerprintTests.serverHello13, outbound: false) == IdentifiedProtocol(kind: .tls, detail: "1.3"))
        #expect(found(TlsFingerprintTests.serverHello12, outbound: false) == IdentifiedProtocol(kind: .tls, detail: "1.2"))
    }

    @Test("An unfinished TLS record asks for the bytes that finish it, once within the limit")
    func tlsNeedsBytes() {
        let hello = TlsFingerprintTests.hello12
        #expect(ProtocolIdentifier.identify(Array(hello.prefix(3)), outbound: true, datagram: false) == .needsBytes(5))
        #expect(ProtocolIdentifier.identify(Array(hello.prefix(40)), outbound: true, datagram: false) == .needsBytes(hello.count))
        let long: [UInt8] = [0x16, 0x03, 0x01, 0x10, 0x00, 0x01]
        #expect(kind(long) == .tls)
    }

    @Test("HTTP/1.x requests and responses, and the HTTP/2 preface (RFC 9112, RFC 9113)")
    func http() throws {
        #expect(found(ascii("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")) == IdentifiedProtocol(kind: .http, detail: "GET"))
        #expect(found(ascii("POST /login HTTP/1.1\r\n")) == IdentifiedProtocol(kind: .http, detail: "POST"))
        #expect(kind(ascii("HTTP/1.1 200 OK\r\n\r\n"), outbound: false) == .http)
        #expect(kind(ascii("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") + [0, 0, 0, 4, 0, 0, 0, 0, 0]) == .http2)
        #expect(kind(ascii("GETX / HTTP/1.1\r\n")) == .unknown)
    }

    @Test("SSH identification strings in either direction (RFC 4253, section 4.2)")
    func ssh() {
        #expect(found(ascii("SSH-2.0-OpenSSH_9.6\r\n")) == IdentifiedProtocol(kind: .ssh, detail: "SSH-2.0-OpenSSH_9.6"))
        #expect(kind(ascii("SSH-1.99-Server\r\n"), outbound: false) == .ssh)
        #expect(kind(ascii("SSH-1.5-old\r\n")) == .unknown)
    }

    @Test("Mail and file transfer banners and commands (RFC 5321, 9051, 1939, 959)")
    func banners() {
        #expect(kind(ascii("220 mail.example.com ESMTP ready\r\n"), outbound: false) == .smtp)
        #expect(kind(ascii("EHLO client.example.com\r\n")) == .smtp)
        #expect(kind(ascii("* OK [CAPABILITY IMAP4rev2] ready\r\n"), outbound: false) == .imap)
        #expect(kind(ascii("+OK POP3 server ready\r\n"), outbound: false) == .pop3)
        #expect(kind(ascii("220 ProFTPD Server (FTP) ready\r\n"), outbound: false) == .ftp)
        #expect(kind(ascii("USER anonymous\r\n")) == .ftp)
        #expect(kind(ascii("220 welcome\r\n"), outbound: false) == .unknown)
    }

    @Test("DNS over TCP: a length, then a standard query or its answer (RFC 1035, section 4.2.2)")
    func dnsOverTCP() {
        let message: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
            + [7] + ascii("example") + [3] + ascii("com") + [0, 0x00, 0x01, 0x00, 0x01]
        let framed = [UInt8(0), UInt8(message.count)] + message
        #expect(kind(framed) == .dnsOverTCP)
        var answer = framed
        answer[4] = 0x81; answer[5] = 0x80; answer[11] = 0x01
        #expect(kind(answer, outbound: false) == .dnsOverTCP)
        var odd = framed
        odd[11] = 0x01
        #expect(kind(odd) == .unknown)
    }

    @Test("QUIC long header Initial packets of version 1 and 2 (RFC 9000, RFC 9369)")
    func quic() throws {
        let v1: [UInt8] = [0xC3, 0x00, 0x00, 0x00, 0x01, 0x08] + Array(repeating: 0xAB, count: 8) + [0x00, 0x00, 0x41, 0x00]
        guard case .identified(let one) = ProtocolIdentifier.identify(v1, outbound: true, datagram: true) else { Issue.record(); return }
        #expect(one == IdentifiedProtocol(kind: .quic, detail: "v1, Initial"))
        var v2 = v1
        v2[0] = 0xD3; v2[1] = 0x6B; v2[2] = 0x33; v2[3] = 0x43; v2[4] = 0xCF
        guard case .identified(let two) = ProtocolIdentifier.identify(v2, outbound: true, datagram: true) else { Issue.record(); return }
        #expect(two == IdentifiedProtocol(kind: .quic, detail: "v2, Initial"))
        #expect(kind([0x43, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07], datagram: true) == .unknown)
        #expect(kind([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0], datagram: true) == .unknown)
    }

    @Test("Remote Desktop: TPKT with an X.224 Connection Request and Confirm (ITU-T T.123, X.224, MS-RDPBCGR)")
    func rdp() {
        let request: [UInt8] = [0x03, 0x00, 0x00, 0x13, 0x0E, 0xE0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00]
        #expect(kind(request) == .rdp)
        let confirm: [UInt8] = [0x03, 0x00, 0x00, 0x13, 0x0E, 0xD0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00]
        #expect(kind(confirm, outbound: false) == .rdp)
    }

    @Test("SMB1 and SMB2 negotiate over a NetBIOS session (MS-SMB2, section 2.1)")
    func smb() {
        let smb2: [UInt8] = [0x00, 0x00, 0x00, 0x40, 0xFE, 0x53, 0x4D, 0x42, 0x40, 0x00]
        #expect(found(smb2) == IdentifiedProtocol(kind: .smb, detail: "SMB2 or later"))
        let smb1: [UInt8] = [0x00, 0x00, 0x00, 0x2F, 0xFF, 0x53, 0x4D, 0x42, 0x72]
        #expect(found(smb1) == IdentifiedProtocol(kind: .smb, detail: "SMB1"))
    }

    @Test("MQTT CONNECT for 3.1.1 and 5 (OASIS MQTT, section 3.1)")
    func mqtt() {
        let v311: [UInt8] = [0x10, 0x10, 0x00, 0x04] + ascii("MQTT") + [0x04, 0x02, 0x00, 0x3C, 0x00, 0x04] + ascii("eNGF")
        #expect(found(v311) == IdentifiedProtocol(kind: .mqtt, detail: "3.1.1"))
        var v5 = v311
        v5[8] = 0x05
        #expect(found(v5) == IdentifiedProtocol(kind: .mqtt, detail: "5"))
        let v31: [UInt8] = [0x10, 0x12, 0x00, 0x06] + ascii("MQIsdp") + [0x03, 0x02, 0x00, 0x3C]
        #expect(found(v31) == IdentifiedProtocol(kind: .mqtt, detail: "3.1"))
    }

    @Test("Modbus/TCP: an MBAP header and a whole request (Modbus Messaging on TCP/IP, section 3.1.3)")
    func modbus() {
        let request: [UInt8] = [0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x00, 0x00, 0x00, 0x02]
        #expect(kind(request) == .modbus)
        var badProtocol = request
        badProtocol[3] = 0x01
        #expect(kind(badProtocol) == .unknown)
        #expect(kind(Array(request.prefix(10))) == .unknown)
    }

    @Test("BitTorrent handshake (BEP 3)")
    func bitTorrent() {
        #expect(kind([19] + ascii("BitTorrent protocol") + Array(repeating: 0, count: 8)) == .bitTorrent)
    }

    @Test("Anything else is unknown, and an empty direction too")
    func unknown() {
        #expect(kind([]) == .unknown)
        #expect(kind(ascii("hello there")) == .unknown)
    }

    @Test("Protocols that do not fit their server port")
    func mismatch() {
        let ssh = IdentifiedProtocol(kind: .ssh)
        #expect(ProtocolIdentifier.mismatch(ssh, port: 443, datagram: false) == "SSH on port 443, which is for TLS")
        #expect(ProtocolIdentifier.mismatch(IdentifiedProtocol(kind: .unknown), port: 443, datagram: false)
            == "Port 443 carries something that is not TLS")
        #expect(ProtocolIdentifier.mismatch(IdentifiedProtocol(kind: .tls), port: 443, datagram: false) == nil)
        #expect(ProtocolIdentifier.mismatch(ssh, port: 22, datagram: false) == nil)
        #expect(ProtocolIdentifier.mismatch(ssh, port: 2222, datagram: false) == nil)
        #expect(ProtocolIdentifier.mismatch(IdentifiedProtocol(kind: .unknown), port: 80, datagram: false) == nil)
        #expect(ProtocolIdentifier.mismatch(IdentifiedProtocol(kind: .tls), port: 80, datagram: false) != nil)
        #expect(ProtocolIdentifier.mismatch(IdentifiedProtocol(kind: .unknown), port: 443, datagram: true) == nil)
    }

    @Test("Detail text from the wire is cut to printable ASCII")
    func detailIsPrintable() throws {
        let banner = ascii("SSH-2.0-") + [0xE2, 0x80, 0x94, 0x07] + ascii("x") + Array(repeating: 0x41, count: 200) + ascii("\r\n")
        let detail = try #require(found(banner)?.detail)
        #expect(detail.unicodeScalars.allSatisfy { (0x20 ... 0x7E).contains($0.value) })
        #expect(detail.count <= 64)
    }

    @Test("Truncated, random and hostile input never crashes and stays within its bounds")
    func fuzz() {
        var generator = SystemRandomNumberGenerator()
        let seeds: [[UInt8]] = [TlsFingerprintTests.hello13, TlsFingerprintTests.serverHello13, ascii("SSH-2.0-x\r\n"),
                                [0x10, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], [0x03, 0x00, 0xFF, 0xFF, 0xFF, 0xE0],
                                [0x00, 0x00, 0x00, 0x00, 0xFE, 0x53, 0x4D, 0x42], [0xC0, 0, 0, 0, 1, 0xFF]]
        for seed in seeds {
            for cut in 0 ... seed.count {
                for outbound in [true, false] {
                    _ = ProtocolIdentifier.identify(Array(seed.prefix(cut)), outbound: outbound, datagram: false)
                    _ = ProtocolIdentifier.identify(Array(seed.prefix(cut)), outbound: outbound, datagram: true)
                }
            }
        }
        for _ in 0 ..< 3000 {
            let count = Int.random(in: 0 ... 300, using: &generator)
            var bytes = (0 ..< count).map { _ in UInt8.random(in: 0 ... 255, using: &generator) }
            if !bytes.isEmpty, Bool.random(using: &generator) { bytes[0] = [0x16, 0x10, 0x03, 0x00, 0xC3, 19].randomElement(using: &generator)! }
            if bytes.count > 1, bytes[0] == 0x16 { bytes[1] = 0x03 }
            let result = ProtocolIdentifier.identify(bytes, outbound: Bool.random(using: &generator), datagram: Bool.random(using: &generator))
            if case .needsBytes(let n) = result { #expect(n <= ProtocolIdentifier.maximumBytes && n > bytes.count) }
        }
        let huge = Array(repeating: UInt8(0x41), count: 1_000_000)
        #expect(kind(huge) == .unknown)
    }

    @Test("A TLS header cut after one or two bytes asks for the rest, not unknown")
    func shortTLSHeader() {
        #expect(ProtocolIdentifier.identify([0x16], outbound: true, datagram: false) == .needsBytes(5))
        #expect(ProtocolIdentifier.identify([0x16, 0x03], outbound: true, datagram: false) == .needsBytes(5))
        #expect(kind([0x16, 0x05]) == .unknown)
    }

    @Test("For an incoming connection the peer is the client")
    func incomingDirection() {
        let request = ascii("GET / HTTP/1.1\r\n\r\n")
        guard case .identified(let got) = ProtocolIdentifier.identify(request, outbound: false, datagram: false, incoming: true) else { Issue.record(); return }
        #expect(got.kind == .http)
        guard case .identified(let reply) = ProtocolIdentifier.identify(ascii("HTTP/1.1 200 OK\r\n"), outbound: true, datagram: false, incoming: true) else { Issue.record(); return }
        #expect(reply.kind == .http)
        #expect(kind(request, outbound: false) == .unknown)
    }

    @Test("An SMTP banner naming an ftp host is SMTP")
    func smtpBannerWithFtpHost() {
        #expect(kind(ascii("220 ftp.example.com ESMTP Postfix\r\n"), outbound: false) == .smtp)
        #expect(kind(ascii("220 ProFTPD Server ready\r\n"), outbound: false) == .ftp)
    }
}
