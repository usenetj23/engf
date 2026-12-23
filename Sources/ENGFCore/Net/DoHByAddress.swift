import Foundation
import Network

enum DoHByAddress {
    static let maxResponseBytes = 80 * 1024
    static let maxHeaderBytes = 16 * 1024

    static func request(url: URL, body: Data) -> Data? {
        guard let host = url.host else { return nil }
        let path = url.path(percentEncoded: true).isEmpty ? "/" : url.path(percentEncoded: true)
        let target = url.query(percentEncoded: true).map { "\(path)?\($0)" } ?? path
        let authority = url.port.map { $0 == 443 ? host : "\(host):\($0)" } ?? host
        let head = "POST \(target) HTTP/1.1\r\nHost: \(authority)\r\nContent-Type: application/dns-message\r\n"
            + "Accept: application/dns-message\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        return Data(head.utf8) + body
    }

    enum Reply: Equatable { case incomplete, body(Data), failed(String) }

    static func parse(_ data: Data, closed: Bool) -> Reply {
        guard let end = data.firstRange(of: Data("\r\n\r\n".utf8)) else {
            if data.count > maxHeaderBytes || closed { return .failed("no complete HTTP header") }
            return .incomplete
        }
        guard let head = String(data: data[..<end.lowerBound], encoding: .utf8) else { return .failed("unreadable HTTP header") }
        let lines = head.components(separatedBy: "\r\n")
        let status = lines.first?.split(separator: " ")
        guard let status, status.count >= 2, status[0].hasPrefix("HTTP/1."), let code = Int(status[1]) else {
            return .failed("not an HTTP reply")
        }
        if (100..<200).contains(code) { return parse(Data(data[end.upperBound...]), closed: closed) }
        guard (200..<300).contains(code) else { return .failed("HTTP status \(code)") }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            headers[line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()] = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
        }
        let rest = Data(data[end.upperBound...])
        if headers["transfer-encoding"]?.lowercased().contains("chunked") == true { return chunked(rest, closed: closed) }
        if let text = headers["content-length"] {
            guard text.allSatisfy({ ("0"..."9").contains($0) }), let length = Int(text), length > 0, length <= maxResponseBytes else {
                return .failed("bad content length")
            }
            if rest.count >= length { return .body(rest.prefix(length)) }
            return closed ? .failed("reply cut short") : .incomplete
        }
        guard closed else { return .incomplete }
        return rest.isEmpty ? .failed("empty reply") : .body(rest)
    }

    private static func chunked(_ data: Data, closed: Bool) -> Reply {
        var body = Data(), index = data.startIndex
        while true {
            guard let lineEnd = data[index...].firstRange(of: Data("\r\n".utf8)) else { return closed ? .failed("reply cut short") : .incomplete }
            let sizeText = String(decoding: data[index..<lineEnd.lowerBound], as: UTF8.self).split(separator: ";").first ?? ""
            guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces), radix: 16), size >= 0,
                  size <= maxResponseBytes - body.count else { return .failed("bad chunk") }
            if size == 0 { return body.isEmpty ? .failed("empty reply") : .body(body) }
            let start = lineEnd.upperBound
            guard data.distance(from: start, to: data.endIndex) >= size + 2 else { return closed ? .failed("reply cut short") : .incomplete }
            let stop = data.index(start, offsetBy: size)
            guard data[stop..<data.index(stop, offsetBy: 2)].elementsEqual(Data("\r\n".utf8)) else { return .failed("bad chunk") }
            body.append(data[start..<stop])
            index = data.index(stop, offsetBy: 2)
        }
    }

    static func send(_ query: Data, url: URL, addresses: [String], timeout: TimeInterval, connectLimit: TimeInterval = .infinity,
                     interfaceType: NWInterface.InterfaceType? = nil) async throws -> Data {
        guard let host = url.host, let message = request(url: url, body: query),
              let port = NWEndpoint.Port(rawValue: UInt16(url.port ?? 443)) else { throw DNSQueryTransportError.invalidURL }
        let target = DNSBootstrap.target(host: host, addresses: addresses)
        return try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            let box = OneShotContinuation()
            let parameters = NWParameters(tls: DNSBootstrap.tls(serverName: target.serverName, alpn: "http/1.1"))
            if let interfaceType { parameters.requiredInterfaceType = interfaceType }
            let conn = NWConnection(host: NWEndpoint.Host(target.connect), port: port, using: parameters)
            let timeoutItem = DispatchWorkItem {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                conn.cancel()
            }
            DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: timeoutItem)
            let connecting = DNSBootstrap.connectLimit(connectLimit, below: timeout) {
                box.resume(continuation, throwing: DNSQueryTransportError.timedOut)
                conn.cancel()
            }
            @Sendable func finish(_ result: Result<Data, Error>) {
                switch result {
                case .success(let data): box.resume(continuation, returning: data)
                case .failure(let error): box.resume(continuation, throwing: error)
                }
                conn.cancel()
            }
            @Sendable func receive(_ sofar: Data) {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { chunk, _, isComplete, error in
                    let got = sofar + (chunk ?? Data())
                    switch parse(got, closed: isComplete || error != nil) {
                    case .body(let body): finish(.success(body))
                    case .failed(let why): finish(.failure(DNSQueryTransportError.sendFailed("DoH: \(why)")))
                    case .incomplete:
                        guard got.count <= maxResponseBytes + maxHeaderBytes else {
                            finish(.failure(DNSQueryTransportError.sendFailed("DoH: reply too large")))
                            return
                        }
                        receive(got)
                    }
                }
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connecting?.cancel()
                    conn.send(content: message, completion: .contentProcessed { error in
                        if let error { finish(.failure(DNSQueryTransportError.sendFailed(String(describing: error)))) } else { receive(Data()) }
                    })
                case .failed(let error), .waiting(let error): finish(.failure(DNSQueryTransportError.sendFailed(String(describing: error))))
                case .cancelled: box.resume(continuation, throwing: DNSQueryTransportError.sendFailed("connection cancelled"))
                default: break
                }
            }
            conn.start(queue: DispatchQueue(label: "io.github.usenetj23.engf.dns.doh"))
        }
    }
}
