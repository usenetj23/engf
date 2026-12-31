import Foundation
import Network
import Security

public struct NetworkSiteProbes: SiteProbes {
    private let timeout: TimeInterval
    private let alertTimeout: TimeInterval

    public init(timeout: TimeInterval = 5, alertTimeout: TimeInterval = 0) {
        self.timeout = timeout
        self.alertTimeout = max(timeout, alertTimeout)
    }

    private func patience(_ waitingForAlert: Bool) -> TimeInterval { waitingForAlert ? alertTimeout : timeout }


    public func systemLookup(_ host: String) async -> SiteLookup {
        let timeout = self.timeout
        return await withTaskGroup(of: SiteLookup.self) { group in
            group.addTask { await Task.detached { Self.getaddrinfoLookup(host) }.value }
            group.addTask {
                try? await Task.sleep(for: .seconds(timeout))
                return .failed(tr("No answer in \(Int(timeout)) seconds"), milliseconds: timeout * 1000)
            }
            let first = await group.next() ?? .failed(tr("No answer"), milliseconds: nil)
            group.cancelAll()
            return first
        }
    }

    private static func getaddrinfoLookup(_ host: String) -> SiteLookup {
        let start = ContinuousClock.now
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var result: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &result)
        let ms = start.duration(to: .now).milliseconds
        defer { if result != nil { freeaddrinfo(result) } }
        guard status == 0 else {
            if status == EAI_NONAME { return .nonexistent(milliseconds: ms) }
            return .failed(String(cString: gai_strerror(status)), milliseconds: ms)
        }
        var found: [String] = []
        var cursor = result
        while let info = cursor {
            var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &buffer, socklen_t(buffer.count), nil, 0, NI_NUMERICHOST) == 0 {
                let text = String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
                if !found.contains(text) { found.append(text) }
            }
            cursor = info.pointee.ai_next
        }
        return .answered(found, milliseconds: ms)
    }

    public func encryptedLookup(_ host: String, via upstream: DNSUpstream, waitingForAlert: Bool) async -> SiteLookup {
        guard let query = DNSBenchmark.query(id: UInt16.random(in: .min ... .max), name: host) else {
            return .failed(tr("Not a name that can be asked"), milliseconds: nil)
        }
        let wait = patience(waitingForAlert)
        let transport = NetworkDNSQueryTransport(plainTimeout: wait, dotTimeout: wait, dohTimeout: wait,
                                                 backedDoHTimeout: wait, connectTimeout: wait)
        let start = ContinuousClock.now
        do {
            let reply = try await transport.send(query, to: upstream)
            let ms = start.duration(to: .now).milliseconds
            return Self.lookup(fromReply: reply, milliseconds: ms)
        } catch {
            return .failed(Self.describe(error), milliseconds: start.duration(to: .now).milliseconds)
        }
    }

    static func lookup(fromReply reply: Data, milliseconds ms: Double) -> SiteLookup {
        guard let packet = try? DNSPacket.parse(reply), packet.isResponse else { return .failed(tr("Not an answer to the question"), milliseconds: ms) }
        switch packet.responseCode {
        case .noError?:
            let addresses = packet.records.compactMap { $0.type == .a || $0.type == .aaaa ? $0.address?.description : nil }
            return .answered(addresses, milliseconds: ms)
        case .notExistent?: return .nonexistent(milliseconds: ms)
        case .refused?: return .refused(milliseconds: ms)
        default: return .failed(tr("The resolver answered with an error"), milliseconds: ms)
        }
    }

    private static func describe(_ error: Error) -> String {
        switch error as? DNSQueryTransportError {
        case .timedOut?: tr("No reply in time")
        case .hostResolutionFailed?: tr("The resolver’s own name could not be found")
        case .emptyResponse?: tr("Empty reply")
        case .httpStatus(let code)?: tr("The resolver answered HTTP \(String(code))")
        default: tr("The resolver could not be reached")
        }
    }


    public func connect(to address: String, port: UInt16, waitingForAlert: Bool) async -> SiteConnect {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return .failed(tr("Bad port"), milliseconds: nil) }
        let outcome = await Self.run(host: address, port: nwPort, tls: nil, timeout: patience(waitingForAlert))
        switch outcome {
        case .ready(let ms, let interface, _): return .connected(milliseconds: ms, interface: interface)
        case .failed(let reason, let ms): return .failed(reason, milliseconds: ms)
        }
    }

    public func handshake(to address: String, serverName: String, waitingForAlert: Bool) async -> SiteHandshake {
        let capture = TrustCapture(serverName: serverName)
        let options = NWProtocolTLS.Options()
        let secOptions = options.securityProtocolOptions
        sec_protocol_options_set_tls_server_name(secOptions, serverName)
        sec_protocol_options_set_verify_block(secOptions, { _, trust, complete in
            capture.evaluate(sec_trust_copy_ref(trust).takeRetainedValue())
            complete(true)
        }, DispatchQueue(label: "io.github.usenetj23.engf.sitecheck.verify"))
        let outcome = await Self.run(host: address, port: 443, tls: options, timeout: patience(waitingForAlert))
        switch outcome {
        case .failed(let reason, let ms):
            var result = capture.result
            result.error = capture.hasEvaluated ? tr("The handshake did not finish: \(reason)") : reason
            result.milliseconds = ms
            return result
        case .ready(let ms, _, let version):
            var result = capture.result
            result.protocolVersion = version
            result.milliseconds = ms
            return result
        }
    }

    private enum Outcome {
        case ready(milliseconds: Double, interface: String?, tlsVersion: String?)
        case failed(String, milliseconds: Double?)
    }

    private static func run(host: String, port: NWEndpoint.Port, tls: NWProtocolTLS.Options?, timeout: TimeInterval) async -> Outcome {
        let parameters = tls.map { NWParameters(tls: $0) } ?? .tcp
        let connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: parameters)
        let queue = DispatchQueue(label: "io.github.usenetj23.engf.sitecheck.connect")
        let start = ContinuousClock.now
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Outcome, Never>) in
                let once = Once(continuation)
                queue.asyncAfter(deadline: .now() + timeout) {
                    once.finish(.failed(tr("No answer in \(Int(timeout)) seconds"), milliseconds: timeout * 1000))
                    connection.cancel()
                }
                connection.stateUpdateHandler = { state in
                    let ms = start.duration(to: .now).milliseconds
                    switch state {
                    case .ready:
                        let path = connection.currentPath
                        let interface = path?.availableInterfaces.first { path?.usesInterfaceType($0.type) == true }?.name
                        var version: String?
                        if tls != nil, let meta = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata {
                            version = tlsName(sec_protocol_metadata_get_negotiated_tls_protocol_version(meta.securityProtocolMetadata))
                        }
                        once.finish(.ready(milliseconds: ms, interface: interface, tlsVersion: version))
                        connection.cancel()
                    case .failed(let error), .waiting(let error):
                        once.finish(.failed(describe(error), milliseconds: ms))
                        connection.cancel()
                    case .cancelled:
                        once.finish(.failed(tr("Cancelled"), milliseconds: ms))
                    default:
                        break
                    }
                }
                connection.start(queue: queue)
            }
        } onCancel: { connection.cancel() }
    }

    private static func tlsName(_ version: tls_protocol_version_t) -> String? {
        switch version {
        case .TLSv10: "TLS 1.0"
        case .TLSv11: "TLS 1.1"
        case .TLSv12: "TLS 1.2"
        case .TLSv13: "TLS 1.3"
        default: nil
        }
    }

    static func describe(_ error: NWError) -> String {
        switch error {
        case .posix(let code):
            switch code {
            case .ECONNREFUSED: return tr("Connection refused: nothing listens there, or a firewall rejects it")
            case .ETIMEDOUT: return tr("Timed out: packets get no answer")
            case .EHOSTUNREACH, .ENETUNREACH: return tr("No route to the host")
            case .ECONNRESET: return tr("Connection reset by the other side or something in between")
            default: return tr("Connection failed (\(String(describing: code)))")
            }
        case .tls(let status): return tr("TLS failed (error \(String(status)))")
        case .dns: return tr("The address could not be resolved")
        default: return tr("Connection failed")
        }
    }
}

private final class Once<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Never>?
    init(_ continuation: CheckedContinuation<T, Never>) { self.continuation = continuation }
    func finish(_ value: T) {
        lock.lock(); let pending = continuation; continuation = nil; lock.unlock()
        pending?.resume(returning: value)
    }
}

private final class TrustCapture: @unchecked Sendable {
    private let lock = NSLock()
    private let serverName: String
    private var value = SiteHandshake()
    private var evaluated = false

    init(serverName: String) { self.serverName = serverName }

    var result: SiteHandshake { lock.lock(); defer { lock.unlock() }; return value }
    var hasEvaluated: Bool { lock.lock(); defer { lock.unlock() }; return evaluated }

    func evaluate(_ trust: SecTrust) {
        let chain = (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        var next = SiteHandshake()
        if let leaf = chain.first, let parsed = SiteCertificate(der: SecCertificateCopyData(leaf) as Data) {
            next.subject = parsed.subject ?? SecCertificateCopySubjectSummary(leaf) as String?
            next.issuer = parsed.issuer
            next.notBefore = parsed.notBefore
            next.notAfter = parsed.notAfter
        }
        var error: CFError?
        SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, serverName as CFString))
        next.isTrusted = SecTrustEvaluateWithError(trust, &error)
        next.trustError = error.map { CFErrorCopyDescription($0) as String }
        if !next.isTrusted {
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, nil))
            next.nameMatches = !SecTrustEvaluateWithError(trust, nil)
        }
        lock.lock(); value = next; evaluated = true; lock.unlock()
    }
}
