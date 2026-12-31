import Foundation
import os

public enum LanScanner {
    public static func targets(in networks: [LanNetwork], attached: [CIDR]) -> (hosts: [String], skipped: [String]) {
        Tool.scanPlan.read(room: 1 << 16, { w in
            w.list(networks.flatMap(\.blocks)) { $0.range($1) }
            w.list(attached) { $0.range($1) }
        }, { r in r.texts().flatMap { hosts in r.texts().map { (hosts, $0) } } }) ?? ([], [])
    }

    public static func identify(_ hosts: [String]) -> [LanFinding] {
        let lock = OSAllocatedUnfairLock<[LanFinding]>(initialState: [])
        let exchanges: [@Sendable () -> [LanFinding]] = [
            { udp(hosts, port: 137, payload: LanProbes.netBIOSQuery) { LanAnswer.netBIOS.finding($1, from: $0) } },
            { udp(hosts, port: 161, payload: LanProbes.snmpQuery) { LanAnswer.snmp.finding($1, from: $0) } },
            { udp(["239.255.255.250"], port: 1900, payload: LanProbes.ssdpQuery) { LanAnswer.ssdp.finding($1, from: $0) } },
        ]
        DispatchQueue.concurrentPerform(iterations: exchanges.count) { index in
            let answers = exchanges[index]()
            lock.withLock { $0.append(contentsOf: answers) }
        }
        DispatchQueue.concurrentPerform(iterations: hosts.count) { index in
            let answers = services(hosts[index])
            lock.withLock { $0.append(contentsOf: answers) }
        }
        return lock.withLock { $0 }
    }

    public static func netBIOSName(of host: String) -> String? {
        udp([host], port: 137, payload: LanProbes.netBIOSQuery) { ip, bytes in
            ip == host ? LanAnswer.netBIOS.finding(bytes, from: ip).flatMap { $0.about.name == nil ? nil : $0 } : nil
        }.first?.about.name
    }

    private static func services(_ ip: String) -> [LanFinding] {
        let questions: [(port: UInt16, payload: [UInt8], answer: LanAnswer)] = [
            (22, [], .ssh), (80, LanProbes.httpQuery, .http), (502, LanProbes.modbusQuery, .modbus), (44818, LanProbes.identityQuery, .etherNetIP),
        ]
        return questions.compactMap { question in
            tcp(ip, port: question.port, send: question.payload).flatMap { question.answer.finding($0, from: ip) }
        }
    }


    private static func endpoint(_ ip: String, port: UInt16) -> sockaddr_in? {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = port.bigEndian
        return inet_pton(AF_INET, ip, &address.sin_addr) == 1 ? address : nil
    }

    private static func send(_ descriptor: Int32, _ payload: [UInt8], to address: sockaddr_in) {
        var address = address
        _ = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                sendto(descriptor, payload, payload.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
    }

    private static func enlargeBuffer(_ descriptor: Int32) {
        var size: Int32 = 1 << 20
        setsockopt(descriptor, SOL_SOCKET, SO_RCVBUF, &size, socklen_t(MemoryLayout<Int32>.size))
    }

    private static func receive(_ descriptor: Int32, wait: TimeInterval, _ take: (String, [UInt8]) -> Void) {
        let deadline = Date().addingTimeInterval(wait)
        var entry = pollfd(fd: descriptor, events: Int16(POLLIN), revents: 0)
        var buffer = [UInt8](repeating: 0, count: 4096)
        var count = 0
        while count < 4096 {
            let left = deadline.timeIntervalSinceNow
            guard poll(&entry, 1, Int32(max(0, min(200, left * 1000)))) > 0 else {
                if left <= 0 { return }
                continue
            }
            var from = sockaddr_in()
            var length = socklen_t(MemoryLayout<sockaddr_in>.size)
            let size = withUnsafeMutablePointer(to: &from) { pointer in
                pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { recvfrom(descriptor, &buffer, buffer.count, 0, $0, &length) }
            }
            guard size > 0 else { continue }
            count += 1
            var text = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            guard inet_ntop(AF_INET, &from.sin_addr, &text, socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
            take(String(decoding: text.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self), Array(buffer.prefix(size)))
        }
    }

    private static func udp(_ hosts: [String], port: UInt16, payload: [UInt8], _ read: (String, [UInt8]) -> LanFinding?) -> [LanFinding] {
        let descriptor = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard descriptor >= 0 else { return [] }
        defer { close(descriptor) }
        var one: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_BROADCAST, &one, socklen_t(MemoryLayout<Int32>.size))
        enlargeBuffer(descriptor)
        var found: [LanFinding] = []
        let take: (String, [UInt8]) -> Void = { ip, bytes in
            if let finding = read(ip, bytes) { found.append(finding) }
        }
        for (index, host) in hosts.enumerated() {
            if let address = endpoint(host, port: port) { send(descriptor, payload, to: address) }
            if index % 64 == 63 { receive(descriptor, wait: 0.02, take) }
        }
        receive(descriptor, wait: 2.5, take)
        return found
    }

    public static func ping(_ hosts: [String]) -> [LanFinding] {
        let descriptor = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
        guard descriptor >= 0 else { return [] }
        defer { close(descriptor) }
        enlargeBuffer(descriptor)
        let asked = Set(hosts)
        var answered: Set<String> = []
        let take: (String, [UInt8]) -> Void = { ip, bytes in
            if asked.contains(ip), LanAnswer.echoReply.read(bytes, { $0.flag() }) == true { answered.insert(ip) }
        }
        for (index, host) in hosts.enumerated() {
            if let address = endpoint(host, port: 0) { send(descriptor, LanProbes.echoRequest(sequence: UInt16(index & 0xffff)), to: address) }
            if index % 32 == 31 { receive(descriptor, wait: 0.02, take) }
        }
        receive(descriptor, wait: 2.5, take)
        return answered.map { LanFinding(ip: $0, source: .ping) }
    }

    private static func tcp(_ ip: String, port: UInt16, send payload: [UInt8]) -> [UInt8]? {
        guard var address = endpoint(ip, port: port) else { return nil }
        let descriptor = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard descriptor >= 0 else { return nil }
        defer { close(descriptor) }
        var one: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
        _ = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        var entry = pollfd(fd: descriptor, events: Int16(POLLOUT), revents: 0)
        var error: Int32 = 0, size = socklen_t(MemoryLayout<Int32>.size)
        guard poll(&entry, 1, 700) > 0, getsockopt(descriptor, SOL_SOCKET, SO_ERROR, &error, &size) == 0, error == 0 else { return nil }
        if !payload.isEmpty { _ = write(descriptor, payload, payload.count) }
        entry.events = Int16(POLLIN)
        var buffer = [UInt8](repeating: 0, count: 2048)
        guard poll(&entry, 1, 900) > 0 else { return nil }
        let count = read(descriptor, &buffer, buffer.count)
        return count > 0 ? Array(buffer.prefix(count)) : nil
    }
}
