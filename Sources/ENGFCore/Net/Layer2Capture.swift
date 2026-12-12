import Foundation

extension Layer2 {
    public static let maximumFindings = 512

    public static func capture(interfaces: [String], duration: TimeInterval) -> [LanFinding] {
        let sockets = interfaces.prefix(8).compactMap { name in openDevice(name).map { (descriptor: $0.descriptor, length: $0.length, name: name) } }
        defer { sockets.forEach { close($0.descriptor) } }
        guard !sockets.isEmpty else { return [] }
        for socket in sockets {
            let requests = [identifyRequest] + ipv4Addresses(of: socket.name).map(discoveryRequest)
            for request in requests { _ = request.withUnsafeBytes { write(socket.descriptor, $0.baseAddress, $0.count) } }
        }
        var found: Set<LanFinding> = []
        let deadline = Date().addingTimeInterval(duration)
        var polled = sockets.map { pollfd(fd: $0.descriptor, events: Int16(POLLIN), revents: 0) }
        while Date() < deadline, found.count < maximumFindings {
            guard poll(&polled, nfds_t(polled.count), 500) > 0 else { continue }
            for (index, entry) in polled.enumerated() where entry.revents & Int16(POLLIN) != 0 {
                var buffer = [UInt8](repeating: 0, count: sockets[index].length)
                let size = read(entry.fd, &buffer, buffer.count)
                guard size > 0 else { continue }
                for frame in frames(Array(buffer.prefix(size))) {
                    if let finding = finding(frame: frame) { found.insert(finding) }
                }
            }
        }
        return Array(found)
    }

    private static func ipv4Addresses(of interface: String) -> [[UInt8]] {
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0, let first = list else { return [] }
        defer { freeifaddrs(list) }
        return sequence(first: first, next: { $0.pointee.ifa_next }).compactMap { entry -> [UInt8]? in
            guard let pointer = entry.pointee.ifa_addr, Int32(pointer.pointee.sa_family) == AF_INET,
                  String(cString: entry.pointee.ifa_name) == interface else { return nil }
            var address = pointer.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr }
            return withUnsafeBytes(of: &address) { Array($0) }
        }
    }

    static func frames(_ buffer: [UInt8]) -> [[UInt8]] {
        var frames: [[UInt8]] = []
        var offset = 0
        while offset + 18 <= buffer.count {
            let (captured, header) = buffer.withUnsafeBytes {
                (Int($0.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self)),
                 Int($0.loadUnaligned(fromByteOffset: offset + 16, as: UInt16.self)))
            }
            guard header >= 18, captured > 0, captured <= buffer.count, offset + header + captured <= buffer.count else { break }
            frames.append(Array(buffer[(offset + header)..<(offset + header + captured)]))
            offset += (header + captured + 3) & ~3
        }
        return frames
    }

    private static func request(_ direction: UInt, _ number: UInt, _ size: Int) -> UInt {
        direction | (UInt(size & 0x1fff) << 16) | (UInt(UInt8(ascii: "B")) << 8) | number
    }

    private struct Instruction { var code: UInt16; var jumpTrue: UInt8; var jumpFalse: UInt8; var value: UInt32 }

    private static func openDevice(_ interface: String) -> (descriptor: Int32, length: Int)? {
        var descriptor: Int32 = -1
        for index in 0..<64 where descriptor < 0 { descriptor = open("/dev/bpf\(index)", O_RDWR) }
        guard descriptor >= 0 else { return nil }
        let out: UInt = 0x4000_0000, into: UInt = 0x8000_0000, none: UInt = 0x2000_0000
        var length: UInt32 = 0, one: UInt32 = 1
        var name = ifreq()
        withUnsafeMutableBytes(of: &name.ifr_name) { target in
            target.copyBytes(from: interface.utf8.prefix(target.count - 1))
        }
        let steps: [(UInt16, UInt8, UInt8, UInt32)] = [
            (0x28, 0, 0, 12),
            (0x15, 11, 0, 0x88cc),
            (0x15, 10, 0, 0x8892),
            (0x15, 0, 5, 0x0800),
            (0x30, 0, 0, 23),
            (0x15, 0, 8, 17),
            (0xb1, 0, 0, 14),
            (0x48, 0, 0, 16),
            (0x15, 4, 5, UInt32(LanProbes.mndpPort)),
            (0x20, 0, 0, 0),
            (0x15, 0, 3, 0x0100_0ccc),
            (0x28, 0, 0, 4),
            (0x15, 0, 1, 0xcccc),
            (0x06, 0, 0, 2048),
            (0x06, 0, 0, 0),
        ]
        var program = steps.map { Instruction(code: $0.0, jumpTrue: $0.1, jumpFalse: $0.2, value: $0.3) }
        let count = UInt32(program.count)
        struct Program { var count: UInt32; var instructions: UnsafeMutableRawPointer? }
        let installed = program.withUnsafeMutableBytes { bytes -> Bool in
            var filter = Program(count: count, instructions: bytes.baseAddress)
            return ioctl(descriptor, request(into, 103, MemoryLayout<Program>.size), &filter) == 0
                && ioctl(descriptor, request(into, 108, MemoryLayout<ifreq>.size), &name) == 0
        }
        guard installed,
              ioctl(descriptor, request(into, 112, 4), &one) == 0,
              ioctl(descriptor, request(out, 102, 4), &length) == 0,
              length >= 1024, length <= 1 << 20 else { close(descriptor); return nil }
        _ = ioctl(descriptor, request(none, 105, 0))
        return (descriptor, Int(length))
    }
}
