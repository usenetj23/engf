import Foundation

public enum ControlError: Error, LocalizedError {
    case socket(String), notRunning, badReply, noAnswer, closed, cutOff

    public var errorDescription: String? {
        switch self {
        case .socket(let reason): tr("The control socket failed: \(reason)")
        case .notRunning: tr("eNGF is not running, or its command line access is turned off in Settings.")
        case .badReply: tr("eNGF sent a reply that could not be read.")
        case .noAnswer: "eNGF did not answer in time."
        case .closed: "eNGF closed the connection before it answered."
        case .cutOff: "Only a part of the answer arrived: it was not read in time, or too many answers waited. \(ControlWire.wasLookedAfter)"
        }
    }
}

enum ControlWire {
    static let maximumRequest = 2 * 1_048_576
    static let maximumReply = 64 * 1_048_576
    static let wasLookedAfter = "eNGF carried the command out or refused it: check which before you run it again."
    static let requestSeconds: TimeInterval = 3

    static func address(_ path: String) throws -> sockaddr_un {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: address.sun_path) else { throw ControlError.socket("the path is too long") }
        withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
        return address
    }

    static func open() throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlError.socket(String(cString: strerror(errno))) }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    static func waitForReply(_ seconds: Int, on fd: Int32) {
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }

    static func isWaiting(_ fd: Int32) -> Bool {
        var byte: UInt8 = 0
        return recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0 && [EAGAIN, EWOULDBLOCK, EINTR].contains(errno)
    }

    static func withAddress(_ address: inout sockaddr_un, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32) -> Int32 {
        withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { body($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }

    static func readLine(_ fd: Int32, limit: Int) -> (line: Data, isWhole: Bool) {
        var data = Data()
        var buffer = [UInt8](repeating: 0, count: 4_096)
        while data.count <= limit {
            let count = read(fd, &buffer, buffer.count)
            guard count > 0 else { break }
            if let end = buffer[0..<count].firstIndex(of: 0x0A) {
                data.append(contentsOf: buffer[0..<end])
                return (data, true)
            }
            data.append(contentsOf: buffer[0..<count])
        }
        return (data, false)
    }

    static func writeLine(_ data: Data, to fd: Int32) {
        var out = data
        out.append(0x0A)
        out.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let count = write(fd, raw.baseAddress! + sent, raw.count - sent)
                guard count > 0 else { return }
                sent += count
            }
        }
    }
}

struct ControlLimits: Sendable {
    var commands = 64
    var ofOneProcess = 16
    var answerSeconds: TimeInterval = 10
    var answerBytes = 128 * 1_048_576
}

private final class ControlPlaces: @unchecked Sendable {
    private struct Place {
        let ticket: UInt64
        let process: pid_t
        var turn: UInt64?
        var bytes = 0
        var cutOff: () -> Void = {}
    }

    private let limits: ControlLimits
    private var places: [Place] = []
    private var last: UInt64 = 0

    init(_ limits: ControlLimits) { self.limits = limits }

    func take(for process: pid_t) -> UInt64? {
        guard places.count(where: { $0.process == process }) < limits.ofOneProcess else { return nil }
        if places.count >= limits.commands {
            guard let index = leaving(by: { _ in 1 }) else { return nil }
            cutOff(index)
        }
        last += 1
        places.append(Place(ticket: last, process: process))
        return last
    }

    func holds(_ bytes: Int, on ticket: UInt64, cutOff: @escaping () -> Void) {
        while places.reduce(bytes, { $0 + ($1.ticket == ticket ? 0 : $1.bytes) }) > limits.answerBytes,
              let index = leaving(except: ticket, by: \.bytes) { self.cutOff(index) }
        guard let index = places.firstIndex(where: { $0.ticket == ticket }) else { return }
        last += 1
        (places[index].turn, places[index].bytes, places[index].cutOff) = (places[index].turn ?? last, bytes, cutOff)
    }

    func give(back ticket: UInt64) { places.removeAll { $0.ticket == ticket } }

    private func leaving(except ticket: UInt64? = nil, by weight: (Place) -> Int) -> Int? {
        let sent = places.indices.filter { places[$0].turn != nil && places[$0].ticket != ticket }.sorted { places[$0].turn! < places[$1].turn! }
        return ControlServer.leaving(sent.map { (places[$0].process, weight(places[$0])) }).map { sent[$0] }
    }

    private func cutOff(_ index: Int) {
        let place = places.remove(at: index)
        place.cutOff()
    }
}

private final class ControlConnection: @unchecked Sendable {
    private let fd: Int32
    private let queue: DispatchQueue
    private let answerSeconds: TimeInterval
    private let places: ControlPlaces
    private let ticket: UInt64
    private let lock = NSLock()
    private var isOpen = true, isAnswered = false
    private var answer = Data(), sent = 0
    private var source: DispatchSourceWrite?
    private static let writesInOneTurn = 32

    init(_ fd: Int32, queue: DispatchQueue, answerSeconds: TimeInterval, places: ControlPlaces, ticket: UInt64) {
        (self.fd, self.queue, self.answerSeconds, self.places, self.ticket) = (fd, queue, answerSeconds, places, ticket)
    }

    deinit {
        guard isOpen else { return }
        queue.async { [fd, places, ticket] in
            places.give(back: ticket)
            close(fd)
        }
    }

    var isWaiting: Bool { lock.withLock { isOpen && ControlWire.isWaiting(fd) } }

    static func programs(from pid: pid_t) -> [String] {
        guard pid > 0 else { return [] }
        return [AppIdentityResolver.executablePath(pid: pid)].compactMap(\.self) + ProcessChain.parents(of: pid)
    }

    func finish(with response: ControlResponse, encoding: DispatchQueue) {
        guard lock.withLock({ defer { isAnswered = true }; return isOpen && !isAnswered }) else { return }
        queue.async { [self] in
            holds(response.output.utf8.count)
            encoding.async { [self] in
                guard lock.withLock({ isOpen }) else { return }
                let line = Self.line(response)
                queue.async { self.send(line) }
            }
        }
    }

    private func holds(_ bytes: Int) { places.holds(bytes, on: ticket) { [weak self] in self?.makeWay() } }

    private func makeWay() {
        if sent == 0, lock.withLock({ isOpen }) { _ = Self.madeWay.withUnsafeBytes { Darwin.write(fd, $0.baseAddress, $0.count) } }
        end()
    }

    private static let madeWay = line(ControlResponse(
        ok: false, output: "Too many answers waited, so this one was dropped. \(ControlWire.wasLookedAfter)", exit: ControlExit.tryLater))

    private static func line(_ response: ControlResponse) -> Data {
        guard let line = try? JSONEncoder().encode(response), line.count < ControlWire.maximumReply else {
            return ((try? JSONEncoder().encode(ControlResponse(ok: false, output: "The answer is too long. Ask for less."))) ?? Data()) + [0x0A]
        }
        return line + [0x0A]
    }

    private func send(_ line: Data) {
        guard lock.withLock({ isOpen }) else { return }
        holds(line.count)
        answer = line
        guard !write() else { return end() }
        let source = DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [self] in if write() { end() } }
        self.source = source
        source.resume()
        queue.asyncAfter(deadline: .now() + answerSeconds) { [weak self] in self?.end() }
    }

    private func write() -> Bool {
        for _ in 0..<Self.writesInOneTurn {
            let count = answer.withUnsafeBytes { Darwin.write(fd, $0.baseAddress! + sent, $0.count - sent) }
            if count < 0, errno == EINTR { continue }
            guard count > 0 else { return errno != EAGAIN }
            sent += count
            if sent == answer.count { return true }
        }
        return false
    }

    private func end() {
        guard lock.withLock({ defer { isOpen = false }; return isOpen }) else { return }
        answer = Data()
        places.give(back: ticket)
        guard let source else { close(fd); return }
        self.source = nil
        source.setCancelHandler { [fd] in close(fd) }
        source.cancel()
    }
}

private final class ControlReading: @unchecked Sendable {
    let fd: Int32
    let process: pid_t
    private(set) lazy var programs = ControlConnection.programs(from: process)
    var source: DispatchSourceRead?
    private(set) var data = Data()

    init(_ fd: Int32) {
        var pid: pid_t = 0
        var size = socklen_t(MemoryLayout<pid_t>.size)
        self.fd = fd
        process = getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &size) == 0 ? pid : 0
    }

    enum Progress { case waiting, whole, failed }

    func read() -> Progress {
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let count = Darwin.read(fd, &buffer, buffer.count)
            if count < 0, errno == EINTR { continue }
            if count < 0 { return errno == EAGAIN ? .waiting : .failed }
            guard count > 0 else { return .whole }
            if let end = buffer[0..<count].firstIndex(of: 0x0A) {
                data.append(contentsOf: buffer[0..<end])
                return .whole
            }
            data.append(contentsOf: buffer[0..<count])
            if data.count > ControlWire.maximumRequest { return .failed }
        }
    }
}

public final class ControlServer: @unchecked Sendable {
    public typealias Handler = @Sendable (ControlRequest, ControlCaller, @escaping @Sendable (ControlResponse) -> Void) -> Void

    private let path: String
    private let queue = DispatchQueue(label: "engf.control")
    private let lock = NSLock()
    private var source: DispatchSourceRead?
    private var readings: [ControlReading] = []
    private let handler: Handler
    private let requestSeconds: TimeInterval
    private let limits: ControlLimits
    private let places: ControlPlaces
    private let answers = DispatchQueue(label: "engf.control.answers", qos: .userInitiated)
    private static let turnedAway = ((try? JSONEncoder().encode(ControlResponse(
        ok: false, output: "eNGF is busy with other commands and did not run this one. Try again.", exit: ControlExit.tryLater))) ?? Data()) + [0x0A]
    static let maximumReadings = 32
    private static let backlog: Int32 = 128

    public convenience init(path: String, handler: @escaping Handler) throws {
        try self.init(path: path, requestSeconds: ControlWire.requestSeconds, handler: handler)
    }

    static func ensureSocketDirectory(for path: String) throws {
        let directory = URL(fileURLWithPath: path).deletingLastPathComponent().path
        guard !directory.isEmpty, directory != "/" else { return }
        try FileManager.default.createDirectory(atPath: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        if directory != "/tmp" {
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory)
        }
    }

    init(path: String, requestSeconds: TimeInterval, limits: ControlLimits = ControlLimits(), handler: @escaping Handler) throws {
        self.path = path
        self.requestSeconds = requestSeconds
        self.limits = limits
        places = ControlPlaces(limits)
        self.handler = handler
        try Self.ensureSocketDirectory(for: path)
        var address = try ControlWire.address(path)
        let fd = try ControlWire.open()
        unlink(path)
        let bound = ControlWire.withAddress(&address) { bind(fd, $0, $1) }
        guard bound == 0, chmod(path, 0o600) == 0, listen(fd, Self.backlog) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
            let reason = String(cString: strerror(errno))
            close(fd)
            throw ControlError.socket(reason)
        }
        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        source.setEventHandler { [weak self] in self?.accept(on: fd) }
        source.setCancelHandler { close(fd) }
        source.resume()
        self.source = source
    }

    public func stop() {
        lock.withLock {
            guard let source else { return }
            source.cancel()
            self.source = nil
            unlink(path)
        }
        queue.sync { while let reading = readings.first { end(reading) } }
    }

    private func accept(on listener: Int32) {
        for _ in 0..<Self.backlog {
            let fd = Darwin.accept(listener, nil, nil)
            guard fd >= 0 else { break }
            var uid = uid_t(), gid = gid_t()
            guard getpeereid(fd, &uid, &gid) == 0, uid == getuid(), fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else { close(fd); continue }
            readings.append(ControlReading(fd))
        }
        while readings.count > Self.maximumReadings, let index = Self.leaving(readings.map { ($0.process, 1) }) {
            let oldest = readings[index]
            advance(oldest)
            end(oldest)
        }
        for reading in readings where reading.source == nil { watch(reading) }
    }

    static func leaving(_ held: [(process: pid_t, weight: Int)]) -> Int? {
        let sums = Dictionary(held.map { ($0.process, $0.weight) }, uniquingKeysWith: +), most = sums.values.max()
        return held.firstIndex { sums[$0.process] == most }
    }

    private func watch(_ reading: ControlReading) {
        _ = reading.programs
        let source = DispatchSource.makeReadSource(fileDescriptor: reading.fd, queue: queue)
        source.setEventHandler { [weak self, weak reading] in
            if let self, let reading { advance(reading) }
        }
        reading.source = source
        source.resume()
        queue.asyncAfter(deadline: .now() + requestSeconds) { [weak self, weak reading] in
            if let self, let reading { end(reading) }
        }
    }

    private func advance(_ reading: ControlReading) {
        guard readings.contains(where: { $0 === reading }) else { return }
        switch reading.read() {
        case .waiting: return
        case .failed: end(reading)
        case .whole:
            guard let ticket = places.take(for: reading.process) else {
                _ = Self.turnedAway.withUnsafeBytes { write(reading.fd, $0.baseAddress, $0.count) }
                return end(reading)
            }
            guard let request = try? JSONDecoder().decode(ControlRequest.self, from: reading.data) else {
                places.give(back: ticket)
                return end(reading)
            }
            end(reading, answering: (request, ticket))
        }
    }

    private func end(_ reading: ControlReading, answering command: (request: ControlRequest, ticket: UInt64)? = nil) {
        guard let index = readings.firstIndex(where: { $0 === reading }) else { return }
        readings.remove(at: index)
        let fd = reading.fd, programs = reading.programs
        let finish = { @Sendable [handler, queue, answers, places, answerSeconds = limits.answerSeconds] in
            guard let command else { close(fd); return }
            let connection = ControlConnection(fd, queue: queue, answerSeconds: answerSeconds, places: places, ticket: command.ticket)
            handler(command.request, ControlCaller(programs: programs, isConnected: { connection.isWaiting })) { response in
                connection.finish(with: response, encoding: answers)
            }
        }
        guard let source = reading.source else { return finish() }
        source.setCancelHandler(handler: finish)
        source.cancel()
    }
}

public enum ControlClient {
    private static let connectTries = 100

    public static func run(_ arguments: [String]) -> Int32 {
        if arguments == ["mcp"] { return MCPService.run() }
        var request: ControlRequest
        switch ControlRequest.read(arguments) {
        case .success(let read): request = read
        case .failure(let problem):
            FileHandle.standardError.write(Data((problem.message + "\n").utf8))
            return ControlExit.usage
        }
        do {
            if let call = request.call, let spec = ControlCatalog.spec(exactly: call.path), spec.takesFile {
                request.call?.options["file"] = nil
                if spec.needsFile || call.option("file") != nil { request.payload = try readPayload(call.option("file")) }
            }
            if request.after != nil { return try stream(request) }
            let response = try send(request, to: defaultPath)
            (response.ok ? FileHandle.standardOutput : FileHandle.standardError).write(Data((response.output + "\n").utf8))
            return response.ok ? ControlExit.success : response.exit ?? ControlExit.failed
        } catch let error as ControlError {
            FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
            switch error {
            case .notRunning, .closed: return ControlExit.unavailable
            case .noAnswer, .cutOff: return ControlExit.tryLater
            case .socket, .badReply: return ControlExit.failed
            }
        } catch {
            FileHandle.standardError.write(Data((error.localizedDescription + "\n").utf8))
            return ControlExit.failed
        }
    }

    static func readPayload(_ path: String?) throws -> String {
        guard let path else { throw ControlError.socket("this command needs --file <path>, or --file - for standard input") }
        let data: Data
        if path == "-" {
            data = FileHandle.standardInput.readData(ofLength: RulePaste.maxBytes + 1)
        } else {
            let url = URL(fileURLWithPath: path)
            guard (try? url.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true else {
                throw ControlError.socket("\(path) is not a file")
            }
            data = try FileHandle(forReadingFrom: url).read(upToCount: RulePaste.maxBytes + 1) ?? Data()
        }
        guard data.count <= RulePaste.maxBytes, let text = String(data: data, encoding: .utf8) else {
            throw ControlError.socket("the file is larger than 1 MB or not UTF-8 text")
        }
        return text
    }

    static let streamTries = 30

    private static func stream(_ first: ControlRequest) throws -> Int32 {
        try stream(first, send: { try send($0, to: defaultPath) }, pause: { Thread.sleep(forTimeInterval: ControlRequest.followInterval) }) { text, isAnswer in
            (isAnswer ? FileHandle.standardOutput : FileHandle.standardError).write(Data(text.utf8))
        }
    }

    static func stream(_ first: ControlRequest, send: (ControlRequest) throws -> ControlResponse, pause: () -> Void,
                       write: (_ text: String, _ isAnswer: Bool) -> Void) throws -> Int32 {
        var request = first, triesLeft = streamTries
        while true {
            let response: ControlResponse
            do {
                response = try send(request)
            } catch ControlError.cutOff where triesLeft > 0 {
                triesLeft -= 1
                pause()
                continue
            }
            guard response.ok else {
                if response.exit == ControlExit.tryLater, triesLeft > 0 {
                    triesLeft -= 1
                    pause()
                    continue
                }
                write(response.output + "\n", false)
                return response.exit ?? ControlExit.failed
            }
            triesLeft = streamTries
            if !response.output.isEmpty { write(response.output, true) }
            let wasStart = request.after == LogStream.start
            request.after = response.cursor ?? request.after
            if !wasStart, !response.output.isEmpty { continue }
            pause()
        }
    }

    public static func send(_ request: ControlRequest, to path: String, patience: Int = ControlApproval.clientSeconds,
                            cancellation: ControlCancellation? = nil) throws -> ControlResponse {
        var address = try ControlWire.address(path)
        let fd = try ControlWire.open()
        defer { cancellation?.detach(); close(fd) }
        guard cancellation?.attach(fd) ?? true else { throw ControlError.closed }
        var tries = 0
        while ControlWire.withAddress(&address, { connect(fd, $0, $1) }) != 0 {
            guard errno == ECONNREFUSED, tries < connectTries else { throw ControlError.notRunning }
            tries += 1
            usleep(10_000)
        }
        ControlWire.writeLine(try JSONEncoder().encode(request), to: fd)
        if request.mayBeAsked { ControlWire.waitForReply(patience, on: fd) }
        let reply = ControlWire.readLine(fd, limit: ControlWire.maximumReply)
        guard !reply.line.isEmpty else { throw ControlWire.isWaiting(fd) ? ControlError.noAnswer : .closed }
        guard reply.isWhole else { throw reply.line.count > ControlWire.maximumReply ? ControlError.badReply : .cutOff }
        guard let response = try? JSONDecoder().decode(ControlResponse.self, from: reply.line) else { throw ControlError.badReply }
        return response
    }

    public static var defaultPath: String {
        Store.defaultURL().deletingLastPathComponent().appendingPathComponent("engfctl.sock").path
    }
}
