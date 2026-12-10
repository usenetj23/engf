import Foundation

public struct ListeningSocket: Sendable, Hashable, Identifiable {
    public var app: AppIdentity
    public var pid: Int32
    public var address: String
    public var port: UInt16
    public var id: String { "listen|\(pid)|\(address)|\(port)" }

    public init(app: AppIdentity, pid: Int32, address: String, port: UInt16) {
        self.app = app; self.pid = pid; self.address = address; self.port = port
    }

    public var isLoopback: Bool { Self.isLoopback(address) }
    public static func isLoopback(_ address: String) -> Bool { address == "::1" || address.hasPrefix("127.") }
}

public enum ListeningSockets {
    struct Row: Equatable {
        var pid: Int32
        var name: String
        var address: String
        var port: UInt16
    }

    private static let resolver = AppIdentityResolver()

    public static func scan() async -> [ListeningSocket] {
        await Task.detached(priority: .utility) {
            let process = SystemObserverBackend.nettopProcess()
            process.arguments = ["-L", "1", "-x", "-n", "-m", "tcp", "-J", "interface,state,bytes_in,bytes_out"]
            let pipe = Pipe()
            process.standardOutput = pipe
            guard (try? process.run()) != nil else { return [] }
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return parse(String(decoding: data, as: UTF8.self)).map {
                ListeningSocket(app: resolver.identity(pid: $0.pid, fallbackName: $0.name), pid: $0.pid, address: $0.address, port: $0.port)
            }
        }.value
    }

    static func parse(_ output: String) -> [Row] {
        var seen: Set<String> = []
        let samples = NettopParser.group(output.split(separator: "\n").compactMap { NettopParser.parse(line: String($0)) })
        return samples.flatMap { process in
            process.sockets.compactMap { socket -> Row? in
                guard socket.isListening, let port = socket.localPort else { return nil }
                let row = Row(pid: process.pid, name: process.name, address: socket.localAddress ?? "*", port: port)
                return seen.insert("\(row.pid)|\(row.address)|\(row.port)").inserted ? row : nil
            }
        }
    }
}
