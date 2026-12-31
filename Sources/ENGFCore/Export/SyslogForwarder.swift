import Foundation
import Network
import Security

public final class SyslogForwarder: @unchecked Sendable {
    public static let shared = SyslogForwarder()

    private let queue = DispatchQueue(label: "engf.syslog.forwarder")
    private var target: SyslogTarget?
    private var connection: NWConnection?
    private var pending = SyslogQueue()
    private var failures = 0
    private var retry: DispatchWorkItem?
    private var status = SyslogStatus()
    private var handler: (@Sendable (SyslogStatus) -> Void)?

    public init() {}

    public func onChange(_ handler: (@Sendable (SyslogStatus) -> Void)?) {
        queue.async { self.handler = handler }
    }

    public func send(_ target: SyslogTarget, _ messages: [String]) {
        queue.async {
            if self.target != target { self.reset(to: target) }
            guard target.transport.isConnection else { target.sendUDP(messages); return }
            self.pending.enqueue(messages)
            self.pump()
        }
    }

    public func configure(_ target: SyslogTarget) {
        queue.async {
            if self.target != target { self.reset(to: target) }
            guard target.transport.isConnection, self.connection == nil, self.retry == nil else { return }
            self.connect(to: target)
        }
    }

    public func stop() {
        queue.async { self.reset(to: nil) }
    }


    private func reset(to new: SyslogTarget?) {
        retry?.cancel(); retry = nil
        let old = connection
        connection = nil
        old?.cancel()
        target = new
        failures = 0
        pending = SyslogQueue()
        status = SyslogStatus()
        publish()
    }

    private func publish() {
        status.queued = pending.count
        status.dropped = pending.dropped
        handler?(status)
    }

    private func pump() {
        guard let target, target.transport.isConnection else { return }
        guard let connection else {
            if retry == nil { connect(to: target) }
            publish()
            return
        }
        guard status.state == .connected else { publish(); return }
        let batch = pending.drain()
        for message in batch {
            connection.send(content: SyslogFraming.octetCounted(message), completion: .contentProcessed { [weak self] error in
                guard let self else { return }
                self.queue.async {
                    if let error {
                        guard self.target == target else { return }
                        self.pending.requeueFront([message])
                        if connection === self.connection { self.fail(error) } else { self.publish() }
                    } else {
                        guard connection === self.connection else { return }
                        self.status.sent += 1
                        self.publish()
                    }
                }
            })
        }
        publish()
    }

    private func connect(to target: SyslogTarget) {
        guard let port = NWEndpoint.Port(rawValue: target.port) else { return }
        let new = NWConnection(host: NWEndpoint.Host(target.host), port: port, using: Self.parameters(for: target, queue: queue))
        connection = new
        status.state = .connecting
        new.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            self.queue.async {
                guard new === self.connection else { return }
                switch state {
                case .ready:
                    self.failures = 0
                    self.status.state = .connected
                    self.status.lastError = nil
                    self.watchForClose(new)
                    self.pump()
                case .waiting(let error), .failed(let error):
                    self.fail(error)
                default:
                    break
                }
            }
        }
        new.start(queue: queue)
        publish()
    }

    private func watchForClose(_ watched: NWConnection) {
        watched.receive(minimumIncompleteLength: 1, maximumLength: 1) { [weak self] _, _, isComplete, error in
            guard let self else { return }
            self.queue.async {
                guard watched === self.connection else { return }
                if let error { self.fail(error) }
                else if isComplete { self.fail(nil) }
                else { self.watchForClose(watched) }
            }
        }
    }

    private func fail(_ error: NWError?) {
        let old = connection
        connection = nil
        old?.cancel()
        failures += 1
        status.state = .waiting
        status.lastError = error.map(Self.describe) ?? stored("The server closed the connection")
        publish()
        guard target != nil, retry == nil else { return }
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.retry = nil
            guard let target = self.target, self.connection == nil else { return }
            self.connect(to: target)
        }
        retry = item
        queue.asyncAfter(deadline: .now() + SyslogBackoff.delay(afterFailures: failures), execute: item)
    }

    private static let refusedCertificate: Set<OSStatus> = [errSSLBadCert, errSSLXCertChainInvalid, errSSLUnknownRootCert, errSSLNoRootCert,
                                                            errSSLCertExpired, errSSLCertNotYetValid, errSSLHostNameMismatch]

    static func describe(_ error: NWError) -> String {
        switch error {
        case .tls(let status) where refusedCertificate.contains(status): stored("The server certificate was not accepted (TLS error \(String(status)))")
        case .tls(let status): stored("TLS error \(String(status))")
        case .posix(let code): String(cString: strerror(code.rawValue))
        case .dns: stored("The server name could not be resolved")
        default: "\(error)"
        }
    }

    private static func parameters(for target: SyslogTarget, queue: DispatchQueue) -> NWParameters {
        guard target.transport == .tls else { return .tcp }
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        if let pin = target.pin {
            sec_protocol_options_set_verify_block(options, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate]
                guard let leaf = chain?.first else { complete(false); return }
                complete(SyslogPin.matches(leaf: SecCertificateCopyData(leaf) as Data, pin: pin))
            }, queue)
        }
        return NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
    }
}
