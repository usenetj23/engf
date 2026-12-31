import ENGFRust
import Foundation

public final class MCPService: @unchecked Sendable {
    public typealias Sender = @Sendable (ControlRequest, ControlCancellation) throws -> ControlResponse

    private static let room = 65_536
    private enum Outcome: UInt8 { case done, refused, closed, failed }

    private let service: OpaquePointer
    private let send: Sender
    private let write: @Sendable (Data) -> Void
    private let lock = NSLock()
    private let queue = DispatchQueue(label: "engf.mcp", attributes: .concurrent)
    private let running = DispatchGroup()
    private var calls: [UInt64: ControlCancellation] = [:]

    public init(version: String, send: @escaping Sender, write: @escaping @Sendable (Data) -> Void) {
        service = Array(version.utf8).withUnsafeBufferPointer { engf_mcp_new($0.baseAddress, $0.count) }
        self.send = send; self.write = write
    }

    deinit { engf_mcp_free(service) }

    public func feed(_ bytes: ArraySlice<UInt8>) {
        bytes.withUnsafeBufferPointer { bytes in act { engf_mcp_feed(service, bytes.baseAddress, bytes.count) } }
    }

    public func finish(within seconds: TimeInterval = 5) {
        act { engf_mcp_finish(service) }
        _ = running.wait(timeout: .now() + seconds)
    }

    func waitForCalls() { running.wait() }

    private func act(_ tell: () -> Void) {
        lock.withLock {
            tell()
            var actions = WireReader(WireReader.filled(room: Self.room) { engf_mcp_take(service, $0, $1) })
            for _ in 0..<(actions.number(UInt32.self) ?? 0) {
                switch actions.number(UInt8.self) {
                case 0: actions.raw().map { write(Data($0)) }
                case 1:
                    guard actions.flag() != nil, let call = actions.number(UInt64.self), let request = actions.raw() else { return }
                    let cancellation = ControlCancellation()
                    calls[call] = cancellation
                    queue.async(group: running) { [self] in ask(call, Data(request), cancellation) }
                default: actions.number(UInt64.self).flatMap { calls.removeValue(forKey: $0) }?.cancel()
                }
            }
        }
    }

    private func ask(_ call: UInt64, _ request: Data, _ cancellation: ControlCancellation) {
        let outcome: Outcome, text: String
        do {
            let response = try send(JSONDecoder().decode(ControlRequest.self, from: request), cancellation)
            (outcome, text) = (response.ok ? .done : .refused, response.output)
        } catch {
            if case ControlError.closed = error { outcome = .closed } else { outcome = .failed }
            text = error.localizedDescription
        }
        act {
            calls[call] = nil
            Array(text.utf8).withUnsafeBufferPointer { engf_mcp_answered(service, call, outcome.rawValue, $0.baseAddress, $0.count) }
        }
    }
}

public extension MCPService {
    static func run(version: String = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0") -> Int32 {
        let server = MCPService(version: version, send: { try ControlClient.send($0, to: ControlClient.defaultPath, cancellation: $1) },
                               write: { ControlWire.writeLine($0, to: STDOUT_FILENO) })
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = read(STDIN_FILENO, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { break }
            server.feed(buffer[0..<count])
        }
        server.finish()
        return ControlExit.success
    }
}

public final class ControlCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var descriptor: Int32?
    private var isCancelled = false

    public init() {}

    func attach(_ fd: Int32) -> Bool {
        lock.withLock {
            guard !isCancelled else { return false }
            descriptor = fd
            return true
        }
    }

    func detach() { lock.withLock { descriptor = nil } }

    public func cancel() {
        lock.withLock {
            isCancelled = true
            if let descriptor { shutdown(descriptor, SHUT_RDWR) }
        }
    }
}

public enum MCPQuestion: Equatable, Sendable {
    case none
    case block(target: String, seconds: Int)
    case addRules
    case turnOn(String), turnOff(String), delete(String)
    case cannotShow

    public enum Pointless: UInt8 { case no, alreadyOn, alreadyOff, builtIn }

    public init(_ request: ControlRequest, rules: Int) {
        let written = Array((try? JSONEncoder().encode(request)) ?? Data())
        var wire = WireReader(written.withUnsafeBufferPointer { bytes in WireReader.filled { engf_mcp_question(bytes.baseAddress, bytes.count, max(0, rules), $0, $1) } })
        guard let code = wire.number(UInt8.self), let seconds = wire.number(Int64.self), let subject = wire.text() else { self = .cannotShow; return }
        self = switch code {
        case 0: .none
        case 1: .block(target: subject, seconds: Int(seconds))
        case 2: .addRules
        case 3: .turnOn(subject)
        case 4: .turnOff(subject)
        case 5: .delete(subject)
        default: .cannotShow
        }
    }

    public func pointless(isOn: Bool, isBuiltIn: Bool) -> Pointless {
        let code: UInt8 = switch self {
        case .none: 0
        case .block: 1
        case .addRules: 2
        case .turnOn: 3
        case .turnOff: 4
        case .delete: 5
        case .cannotShow: 6
        }
        return Pointless(rawValue: engf_mcp_pointless(code, isOn, isBuiltIn)) ?? .no
    }
}

public extension ControlRequest {
    var insideMCP: ControlRequest? { readInsideMCP?.request }

    var changesThroughMCP: Bool { readInsideMCP?.changes ?? false }

    private var readInsideMCP: (request: ControlRequest, changes: Bool)? {
        guard command == .mcp, let written = try? JSONEncoder().encode(self) else { return nil }
        let inside = Array(written).withUnsafeBufferPointer { bytes in WireReader.filled { engf_mcp_inside(bytes.baseAddress, bytes.count, $0, $1) } }
        guard let changes = inside.first, let request = try? JSONDecoder().decode(ControlRequest.self, from: Data(inside.dropFirst())) else { return nil }
        return (request, changes != 0)
    }
}

public extension ControlResponse {
    var forAIApp: ControlResponse {
        guard !ok else { return self }
        var response = self
        response.output = output.throughLibrary { engf_mcp_error($0, $1, $2, $3) }
        return response
    }
}

extension String {
    func throughLibrary(_ change: (UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<UInt8>?, Int) -> Int) -> String {
        var text = self
        return text.withUTF8 { bytes in String(decoding: WireReader.filled { change(bytes.baseAddress, bytes.count, $0, $1) }, as: UTF8.self) }
    }
}
