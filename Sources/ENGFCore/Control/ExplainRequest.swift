import Foundation

public enum ExplainRequest: Equatable, Sendable {
    case lastDenied(app: String?)
    case last
    case entry(Int64)
    case whatIf(host: String, app: String, port: UInt16?, transport: TransportProtocol?)

    public static func parse(_ call: ControlCall) -> Result<ExplainRequest, ControlCall.Problem> {
        ControlLibrary.explain.judge(call.write).flatMap { answer in
            var answer = answer
            return ExplainRequest(&answer).map(Result.success) ?? .failure(.unknown)
        }
    }

    private init?(_ wire: inout WireReader) {
        switch wire.number(UInt8.self) {
        case 0:
            guard let app = wire.optionalText() else { return nil }
            self = .lastDenied(app: app)
        case 1: self = .last
        case 2:
            guard let id = wire.number(Int64.self) else { return nil }
            self = .entry(id)
        case 3:
            guard let host = wire.text(), let app = wire.text(), let port = wire.optional({ $0.number(UInt16.self) }),
                  let transport = wire.optional({ $0.number(UInt8.self).flatMap { TransportProtocol.allCases.dropFirst(Int($0)).first } }) else { return nil }
            self = .whatIf(host: host, app: app, port: port, transport: transport)
        default: return nil
        }
    }
}
