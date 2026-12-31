import Foundation
@testable import ENGFCore


struct ReferenceVPNTrust: Sendable {
    static let delay: TimeInterval = 5

    private(set) var isTrusted = false
    private var upSince: Date?

    init() {}

    mutating func observe(_ carries: Bool, at now: Date) -> Bool {
        guard carries else {
            upSince = nil
            defer { isTrusted = false }
            return isTrusted
        }
        if upSince == nil { upSince = now }
        return settle(at: now)
    }

    mutating func settle(at now: Date) -> Bool {
        guard !isTrusted, let upSince, now.timeIntervalSince(upSince) >= Self.delay else { return false }
        isTrusted = true
        return true
    }
}

struct ReferenceKeyRetry: Sendable {
    private static let closeTries = 30
    private(set) var attempts = 0
    private var gone = 0

    init() {}

    mutating func delay(after answer: SavedConfiguration) -> Int? {
        attempts += 1
        switch answer {
        case .keyUnavailable:
            return attempts <= Self.closeTries ? 1 : 10
        case .keyGone:
            gone += 1
            return gone <= Self.closeTries ? 1 : nil
        case .none, .ready, .damaged:
            return nil
        }
    }
}

enum ReferenceGate {
    static func afterRefusal(_ fault: ConfigurationFault, isStrict: Bool, hadRules: Bool) -> (needsStrict: Bool, fault: ConfigurationFault) {
        let isUnread = fault.kind == .onlyEssentials
        var told = fault
        told.kind = hadRules ? .rejected : isUnread || isStrict ? .onlyEssentials : .rejectedFirst
        return (isUnread && !hadRules, told)
    }

    static func trustsExit(_ configuration: FilterConfiguration, fromApp: Bool, networkChangedAt: Date?) -> Bool {
        guard fromApp, let read = configuration.exitReadAt else { return false }
        return networkChangedAt.map { read > $0 } ?? true
    }

    static func resolve(main: SavedConfiguration, previous: @autoclosure () -> SavedConfiguration, wasSaved: @autoclosure () -> Bool = true,
                               now: Date = Date()) -> (saved: SavedConfiguration, fault: ConfigurationFault?) {
        let waiting = ConfigurationFault(kind: .keyUnavailable, reason: FilterProblem.keyNotGiven, at: now)
        let why: String
        switch main {
        case .ready: return (main, nil)
        case .keyUnavailable: return (main, waiting)
        case .keyGone: why = FilterProblem.keyGone
        case .damaged(let reason): why = reason
        case .none: why = stored("the saved file is missing")
        }
        let copy = previous()
        switch copy {
        case .ready: return (copy, ConfigurationFault(kind: .restoredPrevious, reason: why, at: now))
        case .keyUnavailable: return (copy, waiting)
        case .none:
            if case .none = main, !wasSaved() { return (.none, nil) }
        case .damaged, .keyGone: break
        }
        let unusable = ConfigurationFault(kind: .unusableSaved, reason: why, at: now)
        for file in [main, copy] { if case .keyGone = file { return (.keyGone, unusable) } }
        return (.damaged(reason: why), unusable)
    }
}

struct ReferenceManagedState {
    private(set) var inForce: ManagedSettings?
    private(set) var payload: Data?
    private(set) var refusal: String?
    private var absentSince: Date?
    var awaitsRelease: Bool { absentSince != nil }
    private static let releaseDelay: TimeInterval = 15

    @discardableResult
    mutating func take(_ reading: ManagedPreferences.Reading, at now: Date) -> Bool {
        let before = inForce
        switch reading {
        case .absent:
            guard inForce != nil || refusal != nil else { absentSince = nil; break }
            let since = absentSince ?? now
            if now.timeIntervalSince(since) >= Self.releaseDelay {
                (inForce, payload, refusal, absentSince) = (nil, nil, nil, nil)
            } else {
                absentSince = since
            }
        case .valid(let settings, let payload): (inForce, self.payload, refusal, absentSince) = (settings, payload, nil, nil)
        case .refused(let reason): (refusal, absentSince) = (reason, nil)
        }
        return inForce != before
    }
}

struct ReferenceInForce {
    enum Remember: CaseIterable { case nothing, saved, app, reverted, accepted }

    var hasHadRules = false, isRefused = false, receivedFromApp = false
    var vpnTrust = ReferenceVPNTrust(), retry = ReferenceKeyRetry()
    var pathChangedAt: Date?

    func way(_ given: FilterConfiguration, _ remember: Remember) -> InForce.Way {
        InForce.Way(isStrict: [.nothing, .accepted].contains(remember) && isRefused, trustsVPN: vpnTrust.isTrusted,
                    trustsExit: remember != .saved && ReferenceGate.trustsExit(given, fromApp: remember == .app || receivedFromApp, networkChangedAt: pathChangedAt),
                    validates: ![.saved, .reverted, .accepted].contains(remember), saves: [.app, .reverted].contains(remember))
    }

    mutating func built(_ remember: Remember) -> Bool {
        isRefused = false
        if ![.nothing, .accepted].contains(remember) { hasHadRules = true }
        switch remember {
        case .nothing, .accepted: return false
        case .saved, .reverted: return true
        case .app: receivedFromApp = true; return true
        }
    }
}
