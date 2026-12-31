import Foundation

public struct ControlGate: Sendable {
    public enum Origin: UInt8, Sendable { case commandLine, aiApp }

    public struct Refusal: Equatable, Sendable {
        public let message: String
        public let exit: Int32
    }

    let mayChange: Bool, mayAsk: Bool
    let isLocked: Bool, isHidden: Bool

    public init(mayChange: Bool, mayAsk: Bool, isLocked: Bool, isHidden: Bool) {
        self.mayChange = mayChange; self.mayAsk = mayAsk; self.isLocked = isLocked; self.isHidden = isHidden
    }

    public func refusal(of request: ControlRequest, by origin: Origin) -> Refusal? {
        var answer = ControlLibrary.gate.ask { wire in
            wire.number(origin.rawValue)
            wire.exactText(request.command.rawValue)
            wire.optional(request.call) { $1.write(&$0) }
            for flag in [mayChange, mayAsk, isLocked, isHidden] { wire.flag(flag) }
        }
        guard let isRefused = answer?.flag() else { return Refusal(message: "That is not a command eNGF knows.", exit: ControlExit.usage) }
        guard isRefused else { return nil }
        let message = answer?.text() ?? "", isUsage = answer?.flag() ?? false
        return Refusal(message: message, exit: isUsage ? ControlExit.usage : ControlExit.refused)
    }
}

public extension ControlCall {
    enum Found: Equatable, Sendable { case one(Int), none, several }

    static func find(_ text: String, among things: [(id: UUID, isNamed: Bool)]) -> Found {
        var answer = ControlLibrary.find.ask { wire in
            wire.exactText(text)
            wire.list(things) { $0.exactText($1.id.uuidString); $0.flag($1.isNamed) }
        }
        switch answer?.number(UInt8.self) {
        case 0:
            guard let place = answer?.number(UInt32.self).map(Int.init), things.indices.contains(place) else { return .none }
            return .one(place)
        case 2: return .several
        default: return .none
        }
    }

    func auditDetail(file bytes: Int?) -> String {
        var answer = ControlLibrary.audit.ask { wire in
            write(&wire)
            wire.optional(bytes) { $0.number(Int64($1)) }
        }
        return answer?.text() ?? "(cannot be shown)"
    }
}
