import Foundation
@testable import ENGFCore


typealias FlowNumber = Int

struct FlowFacts: Equatable {
    enum Transport: Equatable { case tcp, udp, icmp }
    var transport = Transport.tcp
    var port = 443
    var isIncoming = false
    var hasAddress = true
    var hasAddressWithData = true
    var hasName = true
    var isAddressUnspecified = false
    var pid: Int32 = 1
    var peer = 1
    var app = 1
    var connection = 1
    var isLoopback = false
    var isSystemResolver = false
}

struct FilterRules: Equatable {
    enum Question: Equatable { case none, changedCode, readSecret, newServer }
    struct Answer: Equatable {
        var action = RuleAction.allow
        var isByRule = false
        var requiresAllow = false
        var goesThroughVPN = false
        var isKillSwitch = false
        var isNameDenied = false
        var question = Question.none
        var suspect: Int?
        var isAllowedWithoutApp = true
    }
    var generation = 0
    var answers: [FlowNumber: Answer] = [:]
    var incoming: [FlowNumber: Answer] = [:]
    var cuts: Set<FlowNumber> = []
    var filters = true
    var isLockdown = false
    var onlyMonitors = false
    var isPaused = false
    var modeAllows = false
    var allowUnanswered = false
    var heldSeconds: TimeInterval = 120
    var readsServerNames = false
    var inspects = false

    func answer(_ flow: FlowNumber, isIncoming: Bool = false) -> Answer { (isIncoming ? incoming[flow] : nil) ?? answers[flow] ?? Answer() }
    var relays: Bool?, killSwitches: Bool?
    var hasRelayRules: Bool { relays ?? answers.values.contains { $0.isKillSwitch || $0.goesThroughVPN } }
    var hasKillSwitchRoutes: Bool { killSwitches ?? answers.values.contains(where: \.isKillSwitch) }
}

struct FlowReading: Equatable {
    enum Name: Equatable { case none, found, needs(Int) }
    enum Inspection: Equatable { case peek(Int), drop, pass }
    enum Lookup: Equatable { case query(id: UInt16, name: Int), answer(id: UInt16, name: Int) }
    var name = Name.none
    var inspection = Inspection.pass
    var isFinished = false
    var tells = false
    var lookup: Lookup?
}

enum FlowVerdict: Equatable {
    case allow, drop, pause
    case peek(inbound: Int, outbound: Int)
    case pass(Int, peek: Int)

    var readsAll: Bool {
        switch self {
        case .peek(.max, .max), .pass(_, .max): true
        default: false
        }
    }

    var passes: Bool {
        switch self {
        case .allow, .peek: true
        case .pass(let bytes, _): bytes > 0
        case .drop, .pause: false
        }
    }
}

enum FilterReason: Int, CaseIterable {
    case rules, unanswered, user, automatic, quit, onlyUser, viaVPN, routeDown, routingOff
}

struct FlowDecision: Equatable {
    var action: RuleAction
    var reason = FilterReason.rules
}

enum FilterAction: Equatable {
    enum Message: Equatable {
        case opened(FlowNumber), blocked(FlowNumber, FilterReason), closed(connection: Int), routed(connection: Int)
        case alert(FlowNumber), alertClosed(FlowNumber)
        case traffic(connection: Int, received: UInt64, sent: UInt64), sample(app: Int, received: UInt64, sent: UInt64)
        case inspected(connection: Int), suspect(FlowNumber)
    }
    case verdict(FlowNumber, FlowVerdict)
    case resume(FlowNumber, FlowVerdict)
    case end(FlowNumber)
    case tell(Message)
    case tellProxy
    case learn(name: Int, app: Int?)
    case acknowledge(FlowNumber)
}
