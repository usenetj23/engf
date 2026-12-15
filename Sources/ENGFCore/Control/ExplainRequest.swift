import Foundation

public enum ExplainRequest: Equatable, Sendable {
    case lastDenied(app: String?)
    case last
    case entry(Int64)
    case whatIf(host: String, app: String, port: UInt16?, transport: TransportProtocol?)

    public struct Problem: Error, Equatable, Sendable {
        public var message: String
    }

    public static let usage = "Name one connection: --last-denied [--app <name>], --last, <log entry id>, or --host <host> --app <app> [--port N] [--proto tcp|udp]."

    public static func parse(_ call: ControlCall) -> Result<ExplainRequest, Problem> {
        func fail(_ text: String) -> Result<ExplainRequest, Problem> { .failure(Problem(message: text + " " + usage)) }
        for (name, values) in call.options where values.count > 1 { return fail("--\(name) is given more than once.") }
        let denied = call.options["last-denied"] != nil, last = call.options["last"] != nil
        let host = call.option("host"), app = call.option("app")
        let named = [denied, last, !call.arguments.isEmpty, host != nil].filter { $0 }.count
        guard named == 1 else { return fail(named == 0 ? "Nothing says which connection." : "More than one way to name the connection.") }
        if host == nil, call.option("port") != nil || call.option("proto") != nil { return fail("--port and --proto go with --host.") }
        if denied { return .success(.lastDenied(app: app)) }
        if last { return app == nil ? .success(.last) : fail("--app does not go with --last.") }
        if let text = call.arguments.first {
            guard app == nil else { return fail("--app does not go with a log entry id.") }
            guard let id = Int64(text), id > 0 else { return fail("\(text) is not a log entry id.") }
            return .success(.entry(id))
        }
        guard let host, !host.isEmpty, !host.contains(where: \.isWhitespace) else { return fail("--host is a host name or an address.") }
        guard let app, !app.isEmpty else { return fail("--host needs --app, the application the connection is from.") }
        var port: UInt16?
        if let text = call.option("port") {
            guard let value = UInt16(text) else { return fail("--port is a number from 0 to 65535.") }
            port = value
        }
        var transport: TransportProtocol?
        if let text = call.option("proto") {
            guard let value = TransportProtocol(rawValue: text.lowercased()) else { return fail("--proto is tcp, udp, quic or icmp.") }
            transport = value
        }
        return .success(.whatIf(host: host, app: app, port: port, transport: transport))
    }
}
