extension ProviderSourceTests {
    static let held = [
        #"""
        private func finish(_ alertID: UUID, verdict: Verdict, byUser: Bool = false) {
            guard let item = lock.withLock({ openFlows.end(alertID) { $0.answer = (verdict, byUser) } }) else { return }
            var connection = item.connection
            connection.verdict = verdict
            var judgements = 0
            while true {
                if connection.verdict.action != .deny, killSwitchHolds(item, in: lock.withLock { engine }, now: Date()) {
                    connection.verdict = Verdict(action: .deny, source: connection.verdict.source, reason: "Blocked: its route is unavailable")
                }
                guard connection.verdict.action != .deny else { return refuse(item, connection) }
                guard let (opening, early) = lock.withLock({ openFlows.waiting(alertID) == nil ? nil : open(item.flow, connection, heldFor: alertID) }) else { return }
                guard opening == .stale else {
                    if let early {
                        IPCServer.shared.send(.routed(id: connection.id, outcome: early))
                    }
                    return resume(item, connection)
                }
                guard mayJudge(&judgements) else {
                    connection.verdict = Verdict(action: .deny, source: connection.verdict.source, reason: "Blocked: other rules came into force each time it was judged")
                    return refuse(item, connection)
                }
                let current = lock.withLock { () -> RuleEngine in
                    openFlows.judge(item.flow.identifier)
                    return engine
                }
                let (decided, allow, ask) = settle(item, allowing: true, in: current, now: Date())
                if let decided, decided.action == .deny {
                    connection.verdict = decided
                } else if decided == nil, !allow, !byUser {
                    connection.verdict = Self.onlyUserMayAllow(ask)
                }
            }
        }
        """#,
        #"""
        private func take(_ report: NEFilterReport, of flow: NEFilterFlow) {
            let id = flow.identifier
            let now = Date()
            switch report.event {
            case .statistics, .flowClosed:
                let closing = report.event == .flowClosed
                let totalIn = UInt64(max(0, report.bytesInboundCount)), totalOut = UInt64(max(0, report.bytesOutboundCount))
                guard let added = lock.withLock({ () -> OpenFlows<Open, Held>.Report? in
                    guard let added = openFlows.report(id, totalIn: totalIn, totalOut: totalOut, closing: closing, now: ProcessInfo.processInfo.systemUptime, date: now)
                    else { return nil }
                    let row = added.item.connection.id
                    if added.isTraffic {
                        IPCServer.shared.send(.traffic(id: row, bytesSent: added.sent, bytesReceived: added.received, at: now))
                    }
                    if added.ends {
                        IPCServer.shared.send(.closed(id: row, at: now))
                    }
                    return added
                }) else { return }
                if added.received > 0 || added.sent > 0 {
                    IPCServer.shared.send(.sample(app: added.item.connection.app, bytesIn: added.received, bytesOut: added.sent, at: now))
                }
            default:
                break
            }
        }
        """#,
        #"""
        override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
            Self.active.withLockUnchecked { $0 = nil }
            TransparentProxyProvider.rulesChanged()
            lock.withLock { scheduleTimer?.cancel(); scheduleTimer = nil; admissionTimer?.cancel(); admissionTimer = nil }
            pathMonitor.cancel()
            let pending = lock.withLock { () -> [UUID] in
                heldTimer?.cancel(); heldTimer = nil
                return openFlows.allWaiting.map(\.alert)
            }
            for id in pending { letGo(id) }
            IPCServer.shared.releaseTraffic()
            completionHandler()
        }
        """#,
        #"""
        private func hold(_ flow: NEFilterSocketFlow, _ connection: Connection, _ alert: PendingAlert, pausedOnData: Bool, seen: SeenRequest,
                          suspect: UUID?, firstData: (offset: Int, bytes: Data, outbound: Bool)? = nil) -> Holding {
            let now = ProcessInfo.processInfo.systemUptime
            let item = Held(flow: flow, connection: connection, alert: alert, pausedOnData: pausedOnData, seen: seen, firstData: firstData)
            return lock.withLock { () -> Holding in
                let requiresAllow = engine.requiresAllow(connection.verdict)
                let configuration = engine.configuration
                switch openFlows.hold(alert.id, of: flow.identifier, item, now: now, wait: TimeInterval(configuration.heldSeconds), requiresAllow: requiresAllow, suspect: suspect) {
                case .stale: return .stale
                case .full:
                    let allow = configuration.allowUnanswered && !requiresAllow
                    return .full(Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow)))
                case .held:
                    watchHeld()
                    IPCServer.shared.send(.alert(alert))
                    return .held
                }
            }
        }
        """#,
        #"""
        private func watched<T: NEFilterVerdict>(_ pause: T, _ alertID: UUID) -> T {
            CallbackEnd.watch(pause) { [weak self] in
                DispatchQueue.global(qos: .userInitiated).async { [weak self] in self?.callbackReturned(alertID) }
            }
        }
        """#,
        #"""
        private func callbackReturned(_ alertID: UUID) {
            let answer = lock.withLock { openFlows.returned(alertID)?.answer }
            guard isActive || answer?.verdict.action == .deny else { return letGo(alertID) }
            guard let answer else { return }
            finish(alertID, verdict: answer.verdict, byUser: answer.byUser)
        }
        """#,
        #"""
        private func letGo(_ alertID: UUID) {
            let stopped = Verdict(action: .allow, source: .filterDisabled, reason: "")
            guard let item = lock.withLock({ () -> Held? in
                let item = openFlows.end(alertID) { if $0.answer?.verdict.action != .deny { $0.answer = (stopped, false) } }
                if item != nil, item?.answer?.verdict.action != .deny { openFlows.release(alertID) }
                return item
            }) else { return }
            if let answer = item.answer, answer.verdict.action == .deny {
                var connection = item.connection
                connection.verdict = answer.verdict
                return refuse(item, connection)
            }
            resumeFlow(item.flow, with: item.pausedOnData ? Self.reporting(NEFilterDataVerdict.allow()) : Self.reporting(NEFilterNewFlowVerdict.allow()))
        }
        """#,
        #"""
        private func watchHeld() {
            guard heldTimer == nil else { return }
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
            timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(250))
            timer.setEventHandler { [weak self] in self?.endDueHeld() }
            heldTimer = timer
            timer.resume()
        }
        """#,
        #"""
        private func endDueHeld() {
            let now = ProcessInfo.processInfo.systemUptime
            for id in lock.withLock({ openFlows.unreturned(now: now) }) {
                log.error("nobody said that the callback of a held flow returned")
                callbackReturned(id)
            }
            let (due, current) = lock.withLock { () -> ([(alert: UUID, expiry: HeldAlerts.Expiry)], RuleEngine) in
                let due = openFlows.due(now: now, allowUnanswered: engine.configuration.allowUnanswered)
                if openFlows.sizes.held == 0 { heldTimer?.cancel(); heldTimer = nil }
                return (due, engine)
            }
            let date = Date()
            for (id, expiry) in due {
                guard let item = lock.withLock({ openFlows.waiting(id) }) else { continue }
                let (decided, allow, asked) = settle(item, allowing: expiry.allows, in: current, now: date)
                if let decided { finish(id, verdict: decided); continue }
                switch expiry {
                case .unansweredAllow, .unansweredDeny:
                    finish(id, verdict: Verdict(action: allow ? .allow : .deny, source: .oneTimeDecision, reason: Verdict.unansweredReason(allowed: allow)))
                case .noAppAllow, .noAppDeny:
                    let isAboutProgram = item.alert.suspicion != nil && asked == item.connection.verdict
                    finish(id, verdict: isAboutProgram && allow
                        ? Verdict(action: .allow, source: .modeDefault(current.configuration.mode), reason: Verdict.quitReason)
                        : current.withoutApp(asked, app: item.connection.app, endpoint: item.connection.endpoint, direction: item.connection.direction, wasHeld: true))
                }
            }
        }
        """#,
        #"""
        private func appConnected(_ connected: Bool) {
            let now = ProcessInfo.processInfo.systemUptime
            lock.withLock { openFlows.appConnected(connected, now: now) }
        }
        """#,
        #"""
        private func resolve(_ alertID: UUID, allow: Bool, origin: AlertDecision.Origin?) {
            let (mode, answer, suspect) = lock.withLock { () -> (OperatingMode, HeldAlerts.Answer, (UUID, String)?) in
                let answer = openFlows.answer(alertID, allow: allow, origin: origin) { $0.answer = (Self.byUser(allow: false), true) }
                let suspect = openFlows.suspect(of: alertID).flatMap { id in openFlows.waiting(alertID).map { (id, $0.connection.endpoint.displayHost) } }
                return (engine.configuration.mode, answer, suspect)
            }
            guard let origin, answer != .ignored else {
                if origin == nil { log.error("ignored an alert answer of an origin this build does not know") }
                return
            }
            var allow = answer == .allow
            if origin != .user, let item = lock.withLock({ openFlows.waiting(alertID) }) {
                let (decided, settled, ask) = settle(item, allowing: allow, in: lock.withLock { engine }, now: Date())
                if let decided { finish(alertID, verdict: decided); return }
                if allow, !settled {
                    finish(alertID, verdict: Self.onlyUserMayAllow(ask))
                    return
                }
                allow = settled
            }
            if allow, origin == .user { noteAllowedNewServer(alertID) }
            if allow, origin == .user, let (suspect, host) = suspect {
                ProcessLink.shared.book.acknowledge(suspect, host: host)
            }
            let verdict: Verdict
            switch origin {
            case .user:
                verdict = Self.byUser(allow: allow)
            case .alertsOff:
                verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                                  reason: "No rule matched. \(allow ? "Allowed" : "Denied") because alerts are switched off")
            case .queueFull:
                verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                                  reason: "No rule matched. \(allow ? "Allowed" : "Denied") because too many alerts were waiting")
            case .firstStart:
                verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                                  reason: "No rule matched. \(allow ? "Allowed" : "Denied") because eNGF was being set up")
            case .watched:
                verdict = Verdict(action: allow ? .allow : .deny, source: .modeDefault(mode),
                                  reason: "\(allow ? "Allowed" : "Denied") while eNGF watches this new application")
            }
            finish(alertID, verdict: verdict, byUser: origin == .user)
        }
        """#,
        #"""
        private func settle(_ item: Held, allowing: Bool, in engine: RuleEngine, now: Date) -> (decided: Verdict?, allow: Bool, ask: Verdict) {
            let verdict = reconsider(item, in: engine, now: now)
            guard verdict.action == .ask else { return (verdict, verdict.action == .allow, verdict) }
            return (nil, allowing && !engine.requiresAllow(verdict), verdict)
        }
        """#,
        #"""
        private func decideHeld(in engine: RuleEngine, now: Date) {
            for (id, item) in lock.withLock({ openFlows.lookThroughWaiting() }) {
                let verdict = reconsider(item, in: engine, now: now)
                if verdict.action != .ask, lock.withLock({ openFlows.claim(id) }) { finish(id, verdict: verdict) }
            }
        }
        """#,
        #"""
        private func release(_ alertID: UUID, _ flow: NEFilterSocketFlow, allowed: Bool) {
            openFlows.release(alertID)
            IPCServer.shared.send(.alertClosed(id: alertID))
        }
        """#
    ]
}
