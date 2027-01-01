import Foundation

public struct EndpointLifecycle: Sendable {
    public enum Activation: Sendable, Equatable {
        case waitingForUser, completed, needsRestart
        case failed(String)
    }

    public enum Removal: Sendable, Equatable {
        case completed, needsRestart, notFound
        case failed(String)
    }

    public enum Input: Sendable, Equatable {
        case wish(CaptureAccessConfig?)
        case found(installed: Bool, enabled: Bool)
        case activation(Activation)
        case removal(Removal)
        case registered(EndpointStatus?)
        case policyAnswer(EndpointApplyResult?, inForce: CaptureAccessConfig? = nil, capabilities: EndpointCapabilities? = nil)
        case linkLost
        case reconnectDue
        case offDeadline(generation: Int)
        case command(CaptureAccessCommand)
    }

    public enum Effect: Sendable, Equatable {
        case requestActivation
        case requestRemoval
        case queryInstalled
        case connect
        case disconnect
        case sendPolicy(CaptureAccessConfig)
        case askStatus(after: TimeInterval)
        case scheduleReconnect(after: TimeInterval)
        case scheduleOffDeadline(after: TimeInterval, generation: Int)
        case report(CaptureAccessState)
        case reportDropped(Int)
        case reportLost(Int)
        case reportCapabilities(EndpointCapabilities)
    }

    public static let connectAttempts = 3
    public static let maximumReconnectDelay: TimeInterval = 30
    public static let offConnectWait: TimeInterval = 2
    public static let pollWhileWaiting: TimeInterval = 10
    public static let pollWhileActive: TimeInterval = 60
    static var heldBack: String { tr("apply the change, which lets more through or watches less (an administrator's password)") }

    public private(set) var state: CaptureAccessState = .off
    public private(set) var policy: CaptureAccessConfig?
    public private(set) var inForce: CaptureAccessConfig?

    private let unavailable: String?
    private var seenFirstWish = false
    private var activationPending = false
    private var activated = false
    private var removing = false
    private var leftover = false
    private var offPending = false
    private var offSent = false
    private var offAccepted = false
    private var offGeneration = 0
    private var linked = false
    private var registeredOnLink = false
    private var sentOnLink: CaptureAccessConfig?
    private var rejected: String?
    private var client: EndpointClientState?
    private var failedConnects = 0
    private var reconnectDelay: TimeInterval = 1
    private var dropped = 0
    private var lost = 0
    private var capabilities = EndpointCapabilities()

    public init(unavailable: String?) { self.unavailable = unavailable }

    public mutating func handle(_ input: Input) -> [Effect] {
        switch input {
        case .wish(let config): return wish(config)
        case .found(let installed, let enabled): return found(installed: installed, enabled: enabled)
        case .activation(let answer): return activationAnswered(answer)
        case .removal(let answer): return removalAnswered(answer)
        case .registered(let status): return registered(status)
        case .policyAnswer(let result, let reported, let capabilities):
            return note(capabilities) + policyAnswered(result, reported: reported)
        case .linkLost: return linkLost()
        case .reconnectDue:
            guard policy != nil, activated, !linked, !removing else { return [] }
            return connect(reporting: state != .connectedElsewhere)
        case .offDeadline(let generation): return offPending && !offSent && generation == offGeneration ? beginRemoval() : []
        case .command(.apply): return applyAgain()
        case .command(.remove): return leftover && policy == nil ? startOff() : []
        }
    }


    private mutating func wish(_ config: CaptureAccessConfig?) -> [Effect] {
        let first = !seenFirstWish
        seenFirstWish = true
        guard let config else { return turnOff(atLaunch: first) }
        if let unavailable { policy = config; return set(.unavailable(unavailable)) }
        policy = config
        let wasLeftover = leftover
        leftover = false
        if offPending {
            offPending = false
            offGeneration += 1
        }
        if removing || activationPending { return [] }
        if !activated || wasLeftover { return activate() }
        if !linked { return connect() }
        guard registeredOnLink else { return [] }
        var effects = sentOnLink == config ? [] : send(config)
        if state == .removing { effects += set(client.map(CaptureAccessState.init(client:)) ?? .connecting) }
        return effects
    }

    private mutating func turnOff(atLaunch: Bool) -> [Effect] {
        let wasWanted = policy != nil
        policy = nil
        rejected = nil
        if unavailable != nil { return set(.off) }
        if atLaunch { return [.queryInstalled] }
        if leftover { return [] }
        guard wasWanted || activated || activationPending else { return set(.off) }
        if activationPending {
            activationPending = false
            return beginRemoval()
        }
        return startOff()
    }

    private mutating func found(installed: Bool, enabled: Bool) -> [Effect] {
        guard policy == nil, installed, !removing else { return [] }
        activated = true
        leftover = true
        let effects = set(.leftInstalled(applying: false))
        return enabled && !linked ? effects + connect(reporting: false) : effects
    }

    private mutating func startOff() -> [Effect] {
        guard !removing else { return set(.removing) }
        offPending = true
        offSent = false
        offAccepted = false
        offGeneration += 1
        var effects = set(.removing)
        if linked, registeredOnLink { return effects + offOrRemove() }
        if !linked { effects += connect(reporting: false) }
        effects.append(.scheduleOffDeadline(after: Self.offConnectWait, generation: offGeneration))
        return effects
    }

    private mutating func offOrRemove() -> [Effect] {
        if inForce?.isOff == true {
            offAccepted = true
            return beginRemoval()
        }
        offSent = true
        offGeneration += 1
        let off = CaptureAccessConfig(ownBundleID: "")
        sentOnLink = off
        return [.sendPolicy(off)]
    }

    private mutating func beginRemoval() -> [Effect] {
        offPending = false
        offGeneration += 1
        removing = true
        activated = false
        leftover = false
        linked = false
        registeredOnLink = false
        sentOnLink = nil
        return set(.removing) + [.disconnect, .requestRemoval]
    }

    private mutating func applyAgain() -> [Effect] {
        guard let policy, linked, registeredOnLink, !offPending else { return [] }
        return send(policy)
    }


    private mutating func activate() -> [Effect] {
        activationPending = true
        return set(.installing) + [.requestActivation]
    }

    private mutating func activationAnswered(_ answer: Activation) -> [Effect] {
        if answer != .waitingForUser { activationPending = false }
        guard policy != nil else { return [] }
        switch answer {
        case .waitingForUser: return set(.needsApproval)
        case .completed:
            activated = true
            failedConnects = 0
            return connect()
        case .needsRestart: return set(.needsRestart)
        case .failed(let reason): return set(.failed(reason))
        }
    }

    private mutating func removalAnswered(_ answer: Removal) -> [Effect] {
        removing = false
        var effects: [Effect]
        switch answer {
        case .completed, .notFound:
            client = nil
            inForce = nil
            effects = set(.off)
        case .needsRestart:
            effects = set(.failed(tr("Restart your Mac to finish removing the extension")))
            leftover = policy == nil
        case .failed(let reason):
            activated = true
            leftover = policy == nil
            effects = set(.failed(offAccepted
                ? tr("The extension was not removed (\(reason)). It lets every program through until it is removed")
                : tr("The extension was not removed (\(reason)). It still applies its last policy")))
        }
        if policy != nil { effects += activated ? connect() : activate() }
        return effects
    }


    private mutating func connect(reporting: Bool = true) -> [Effect] {
        linked = true
        registeredOnLink = false
        sentOnLink = nil
        return (reporting ? set(.connecting) : []) + [.connect]
    }

    private mutating func registered(_ status: EndpointStatus?) -> [Effect] {
        guard linked else { return [] }
        guard let status else { return set(.failed(tr("The extension sent a status eNGF does not understand"))) }
        if status.connectedElsewhere { return otherSession() }
        let firstOnLink = !registeredOnLink
        registeredOnLink = true
        failedConnects = 0
        reconnectDelay = 1
        client = status.client
        if let reported = status.policy { inForce = reported }
        var effects: [Effect] = []
        effects += setCapabilities(status.capabilities)
        if status.droppedEvents != dropped {
            dropped = status.droppedEvents
            if dropped > 0 { effects.append(.reportDropped(dropped)) }
        }
        if status.lostEvents != lost {
            lost = status.lostEvents
            effects.append(.reportLost(lost))
        }
        if offPending { return effects + (firstOnLink && !offSent ? offOrRemove() : []) }
        guard let policy else {
            if leftover {
                let applying = status.client == .running && inForce.map { !$0.isOff } == true
                effects += set(.leftInstalled(applying: applying))
            }
            return effects
        }
        effects += keepInForce(policy, firstOnLink: firstOnLink)
        effects += set(rejected.map(CaptureAccessState.policyRejected) ?? CaptureAccessState(client: status.client))
        effects.append(.askStatus(after: state.isActive ? Self.pollWhileActive : Self.pollWhileWaiting))
        return effects
    }

    private mutating func keepInForce(_ policy: CaptureAccessConfig, firstOnLink: Bool) -> [Effect] {
        guard let inForce else { return firstOnLink ? send(policy) : [] }
        if policy.appliesTheSamePolicy(as: inForce) {
            rejected = nil
            return []
        }
        if sentOnLink != nil { return [] }
        if policy.weakens(comparedTo: inForce) {
            if rejected == nil { rejected = Self.heldBack }
            return []
        }
        return send(policy)
    }

    private mutating func send(_ config: CaptureAccessConfig) -> [Effect] {
        sentOnLink = config
        return [.sendPolicy(config)]
    }

    private mutating func policyAnswered(_ result: EndpointApplyResult?, reported: CaptureAccessConfig?) -> [Effect] {
        if let reported {
            inForce = reported
        } else if result == .accepted, let sent = sentOnLink {
            inForce = sent
        }
        if offPending {
            guard offSent else { return [] }
            offAccepted = inForce?.isOff == true
            return beginRemoval()
        }
        guard let policy else { return [] }
        if result == .accepted {
            if inForce.map({ policy.appliesTheSamePolicy(as: $0) }) ?? true { rejected = nil }
            return set(rejected.map(CaptureAccessState.policyRejected) ?? client.map(CaptureAccessState.init(client:)) ?? .connecting)
        }
        rejected = result?.reason ?? tr("the extension did not answer")
        return set(.policyRejected(rejected ?? ""))
    }

    private mutating func otherSession() -> [Effect] {
        linked = false
        registeredOnLink = false
        sentOnLink = nil
        if offPending { return beginRemoval() }
        let wait = reconnectDelay
        reconnectDelay = min(wait * 2, Self.maximumReconnectDelay)
        let retry: [Effect] = policy != nil ? [.scheduleReconnect(after: wait)] : []
        return set(policy != nil ? .connectedElsewhere : state) + [.disconnect] + retry
    }

    private mutating func linkLost() -> [Effect] {
        guard linked else { return [] }
        let wasRegistered = registeredOnLink
        linked = false
        registeredOnLink = false
        sentOnLink = nil
        if offPending { return beginRemoval() }
        guard policy != nil, activated, !removing else { return [] }
        if !wasRegistered { failedConnects += 1 }
        if failedConnects >= Self.connectAttempts {
            failedConnects = 0
            activated = false
            return activate()
        }
        let wait = reconnectDelay
        reconnectDelay = min(wait * 2, Self.maximumReconnectDelay)
        return set(.connecting) + [.scheduleReconnect(after: wait)]
    }

    private mutating func note(_ reported: EndpointCapabilities?) -> [Effect] {
        guard let reported else { return [] }
        if policy != nil { client = reported.overall }
        return setCapabilities(reported)
    }

    private mutating func setCapabilities(_ next: EndpointCapabilities) -> [Effect] {
        guard next != capabilities else { return [] }
        capabilities = next
        return [.reportCapabilities(next)]
    }

    private mutating func set(_ next: CaptureAccessState) -> [Effect] {
        guard next != state else { return [] }
        state = next
        return [.report(next)]
    }
}
