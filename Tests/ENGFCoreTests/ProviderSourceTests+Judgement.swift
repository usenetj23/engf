extension ProviderSourceTests {
    static let judgement = [
        #"""
        private func routedVerdict(_ seen: SeenRequest, flow: NEFilterSocketFlow, in engine: RuleEngine, now: Date,
                                   heldAlert: UUID? = nil) -> (RoutingTable.Judgement, Verdict) {
            let proxyActive = TransparentProxyProvider.isRunning
            let vpn = engine.hasVPNRouteRules && proxyActive ? TransparentProxyProvider.vpnRouting() : nil
            var hosts = [seen.endpoint.host]
            if case .some(let other) = seen.evidence { hosts.append(other) }
            var request = ConnectionRequest(app: seen.app, endpoint: seen.endpoint, direction: seen.direction, interface: seen.interface)
            request.aliases = seen.direction == .outgoing ? aliases(of: hosts, scope: seen.app.id, at: now) : [:]
            request.isRelayed = seen.isRelayed
            let judged = RoutingTable.judge(request, alternativeHost: seen.evidence, socketProtocol: flow.socketProtocol, in: engine, vpn: vpn,
                                            proxyActive: proxyActive, isStarterDoubted: seen.isStarterDoubted, now: now)
            return (judged, enforceRoute(judged, flow: flow, heldAlert: heldAlert))
        }
        """#,
        #"""
        private func enforceRoute(_ judged: RoutingTable.Judgement, flow: NEFilterSocketFlow, heldAlert: UUID?) -> Verdict {
            let verdict = judged.verdict
            guard verdict.action == .allow || verdict.action == .ask else { return verdict }
            if let rule = judged.vpnRule {
                let id = flow.identifier
                let admitted = lock.withLock { () -> Bool in
                    if let heldAlert, openFlows.waiting(heldAlert) == nil { return true }
                    return openFlows.admit(id, clock: AdmissionClock.now)
                }
                if admitted { return verdict }
                log.error("blocked a connection of \(judged.request.app.name, privacy: .public) the routing proxy cannot take through its VPN")
                return Verdict(action: .deny, source: .rule(rule), reason: "Blocked: its route through a VPN could not be used")
            }
            guard judged.isGuarded else { return verdict }
            return Verdict(action: .deny, source: judged.guardRule.map { .rule($0) } ?? verdict.source,
                           reason: "Blocked: its route is unavailable because routing is not running")
        }
        """#,
        #"""
        private func question(_ connection: Connection, suspect: SuspectProcess?, pidVersion: Int32?, in engine: RuleEngine, seen: SeenRequest) -> Decision {
            let isNew = engine.configuration.isNewServer(Self.serverNames(of: seen), of: connection.app)
            guard suspect != nil || isNew else { return .allow(connection) }
            let host = connection.endpoint.displayHost, isLoopback = Self.isLoopback(connection.endpoint.ip)
            let allowed = OpenFlows<Open, Held>.Allowed(suspect: suspect.map { ($0.id, $0.reason == .readSecret) }, isLoopback: isLoopback,
                                                        isByRule: connection.verdict.matchedRuleID != nil, onlyMonitors: engine.configuration.monitorOnly,
                                                        hasApp: IPCServer.shared.hasClient, isNewServer: isNew, host: host, server: Self.newServerKey(seen))
            let (reason, tells) = lock.withLock { openFlows.question(allowed) }
            if let suspect, suspect.reason == .readSecret, !isLoopback {
                if tells {
                    IPCServer.shared.send(.suspect(SuspectConnection(suspect: suspect, connection: connection)))
                }
            }
            guard let reason else { return .allow(connection) }
            return asking(reason, connection, pidVersion: pidVersion, seen: seen, suspect: reason == .newServer ? nil : suspect?.id)
        }
        """#,
        #"""
        private func noteAllowedNewServer(_ alertID: UUID) {
            lock.withLock {
                guard let asked = openFlows.waiting(alertID), asked.alert.suspicion == .newServer else { return }
                openFlows.allowServer(Self.newServerKey(asked.seen))
            }
        }
        """#,
        #"""
        private func decide(_ flow: NEFilterSocketFlow, remote: (ip: String, port: UInt16)) -> Decision {
            let currentEngine = lock.withLock { () -> RuleEngine in
                openFlows.judge(flow.identifier)
                return engine
            }
            let now = Date()
            var app = identity(of: flow)
            app.userID = Self.auditToken(of: flow).map { audit_token_to_ruid($0) }
            let pid = Self.pid(of: flow)
            let pidVersion = pid == nil ? nil : Self.auditToken(of: flow).map { audit_token_to_pidversion($0) }
            app.startedByPath = pid.flatMap(ResponsibleProcess.executable(for:))
            app.script = Self.auditToken(of: flow).flatMap { InterpreterScript.shared.script(of: $0, executable: app.path) }
            if currentEngine.needsResponsibleApp, let pid { app.responsible = resolver.responsibleApp(for: pid) }
            let book = ProcessLink.shared.book
            let readsPrograms = currentEngine.needsAncestors || book.isFollowing
            let line = pid.flatMap { readsPrograms || book.hasSuspects ? resolver.line(of: $0, book: book, readsPrograms: readsPrograms) : nil }
            if let programs = line?.programs, !programs.isEmpty { app.ancestors = programs }
            let isStarterDoubted = (app.responsible != nil || app.ancestors != nil) && Self.auditToken(of: flow).map { !AppIdentityResolver.isCurrent($0) } ?? false
            var direction: TrafficDirection = flow.direction == .inbound ? .incoming : .outgoing
            if direction == .incoming, flow.socketProtocol == IPPROTO_UDP || flow.socketProtocol == IPPROTO_ICMP || flow.socketProtocol == IPPROTO_ICMPV6, let pid,
               lock.withLock({ openFlows.isReply(.init(pid: pid, ip: remote.ip, port: remote.port), at: now) }) {
                direction = .outgoing
            }
            let transport: TransportProtocol
            switch flow.socketProtocol {
            case IPPROTO_TCP: transport = .tcp
            case IPPROTO_UDP: transport = remote.port == 443 ? .quic : .udp
            case IPPROTO_ICMP, IPPROTO_ICMPV6: transport = .icmp
            default: transport = .udp
            }
            let claimed = DNSLookupFlow.judgedName(
                (flow.remoteHostname ?? Self.remoteName(of: flow)).flatMap { $0.isEmpty || IPAddress($0) != nil ? nil : $0 },
                isLookup: DNSLookupFlow.isLookup(udp: flow.socketProtocol == IPPROTO_UDP, port: remote.port, direction: direction),
                proxyAnswers: { DNSProxyProvider.isRunning && IPCServer.shared.dns.answersLocally($0) })
            let attribution = direction == .outgoing
                ? lock.withLock { HostAttribution.resolve(claimed: claimed, address: remote.ip, names: names, scope: app.id, at: now) }
                : HostAttribution(primary: claimed)
            let onLocalSubnet = interfaces.isOnLocalSubnet(remote.ip)
            let onLink = interfaces.isOnLinkSubnet(remote.ip)
            let onBroadcast = interfaces.isSubnetBroadcast(remote.ip)
            let seenInterface = Self.localAddress(of: flow).flatMap { interfaces.interface(forLocalAddress: $0) }
                ?? interfaces.interface(routingTo: remote.ip)
                ?? NetworkInterface(name: "unknown", kind: .other)
            let localPort = Self.localPort(of: flow)
            let seen = SeenRequest(app: app, endpoint: Endpoint(host: attribution.primary, ip: remote.ip, port: remote.port, transport: transport,
                                                                onLocalSubnet: onLocalSubnet, localPort: localPort, onLink: onLink, onBroadcast: onBroadcast),
                                   direction: direction, interface: seenInterface, evidence: attribution.alternative,
                                   isRelayed: Self.isRelayed(flow, to: remote, direction: direction, interface: seenInterface), isStarterDoubted: isStarterDoubted)
            let (chosen, verdict) = routedVerdict(seen, flow: flow, in: currentEngine, now: now)
            let interface = chosen.request.interface
            var endpoint = seen.endpoint
            endpoint.host = chosen.request.host

            var connection = Connection(app: app, endpoint: endpoint, direction: direction, interface: interface,
                                        state: transport == .tcp ? .established : .datagram, firstSeen: now,
                                        establishedAt: transport == .tcp ? now : nil, isLive: true,
                                        pid: pid, verdict: verdict)
            switch verdict.action {
            case .allow:
                guard direction == .outgoing else { return .allow(connection) }
                let suspect = line.flatMap { book.suspicion(of: $0.processes, host: endpoint.displayHost, at: now) }
                return question(connection, suspect: suspect, pidVersion: pidVersion, in: currentEngine, seen: seen)
            case .deny, .pass:
                return .deny(connection)
            case .ask:
                guard IPCServer.shared.hasClient else {
                    connection.verdict = currentEngine.withoutApp(verdict, app: app, endpoint: endpoint, direction: direction)
                    return connection.verdict.action == .allow ? .allow(connection) : .deny(connection)
                }
                var alert = PendingAlert(createdAt: now, app: app, endpoint: endpoint, direction: direction,
                                         interface: interface, pid: connection.pid)
                alert.pidVersion = pidVersion
                return .ask(connection, alert, seen: seen)
            }
        }
        """#,
        #"""
        private static func serverNames(of seen: SeenRequest) -> [String] {
            var names = [seen.endpoint.displayHost]
            if case .some(let other) = seen.evidence { names.append(other ?? seen.endpoint.ip) }
            return names
        }
        """#
    ]
}
