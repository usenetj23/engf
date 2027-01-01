import Foundation
import ENGFCore

extension AppModel {

    public var threatIntelSummary: String {
        switch settings.threatIntelProvider {
        case .none: tr("Off: eNGF never asks a provider about your connections.")
        case .opencti: tr("New remote addresses are checked against your OpenCTI platform.")
        default: tr("New remote addresses are checked against \(settings.threatIntelProvider.title).")
        }
    }

    public func threatVerdict(forIP ip: String) -> ThreatIntelVerdict? { threatVerdicts[ip] }

    func checkThreatIntelligence(now: Date = Date()) {
        threatIntelSchedule.prune(now: now)
        guard settings.checkNewAddressesAutomatically, let account = activeThreatAccount(now: now) else { return }
        let provider = account.provider
        let key = account.apiKey
        let window = now.addingTimeInterval(-3_600)
        var candidates: [String] = []
        for connection in connectionsSince(window) {
            let ip = connection.endpoint.ip
            guard connection.endpoint.onLocalSubnet != true, ThreatIntelFetcher.isShareable(ip),
                  threatIntelChecks[ip] == nil, !candidates.contains(ip),
                  threatIntelSchedule.isDue(ip: ip, provider: provider, apiKey: key,
                                            verdict: threatVerdicts[ip], now: now) else { continue }
            candidates.append(ip)
        }
        let unknown = candidates.filter { threatVerdicts[$0] == nil }
        let stale = candidates.filter { threatVerdicts[$0] != nil }
        for ip in (unknown + stale).prefix(5) { startThreatIntelCheck(ip, now: now) }
    }

    public func threatChecksToday(_ account: ThreatIntelAccount) -> Int {
        threatIntelCache.used(account.provider, apiKey: account.apiKey, now: clock())
    }

    public var abuseIPDBChecksToday: Int {
        threatIntelCache.used(.abuseipdb, apiKey: settings.threatIntelAPIKey, now: clock())
    }

    func canUse(_ account: ThreatIntelAccount, now: Date) -> Bool {
        threatIntelSchedule.providerAvailable(account.provider, apiKey: account.apiKey, now: now)
            && threatIntelCache.canSend(account.provider, apiKey: account.apiKey, dailyLimit: account.dailyLimit, now: now)
    }

    public func activeThreatAccount(now: Date? = nil) -> ThreatIntelAccount? {
        let now = now ?? clock()
        return settings.threatIntelAccounts.first { canUse($0, now: now) }
    }

    func canSendThreatIntelCheck(now: Date) -> Bool { activeThreatAccount(now: now) != nil }

    func persistThreatIntelCache() {
        guard let data = try? JSONEncoder().encode(threatIntelCache) else { return }
        persist(.setting(StoreKey.threatIntelCache, String(decoding: data, as: UTF8.self)))
    }

    public func refreshThreatVerdict(forIP ip: String) {
        guard settings.threatIntelProvider != .none else { return }
        let now = clock()
        guard threatIntelChecks[ip] == nil, canSendThreatIntelCheck(now: now) else { return }
        if let verdict = threatVerdicts[ip], settings.threatIntelAccounts.contains(where: { $0.provider == verdict.provider }),
           ThreatIntelSchedule.isFresh(verdict, now: now) { return }
        startThreatIntelCheck(ip, now: now)
    }

    private func startThreatIntelCheck(_ ip: String, now: Date) {
        guard let account = activeThreatAccount(now: now) else { return }
        let provider = account.provider
        let key = account.apiKey
        let base = account.baseURL
        let fetcher = threatIntelFetcher
        if ThreatIntelFetcher.isShareable(ip) {
            threatIntelCache.spend(provider, apiKey: key, now: now)
            persistThreatIntelCache()
        }
        threatIntelChecks[ip] = Task { @MainActor [weak self] in
            let verdict = await fetcher.check(ip: ip, provider: provider, apiKey: key, baseURL: base)
            guard let self, !Task.isCancelled else { return }
            self.threatIntelChecks[ip] = nil
            self.threatIntelSchedule.record(verdict, apiKey: key, now: self.clock())
            self.threatIntelCache.record(verdict, apiKey: key, now: self.clock())
            self.persistThreatIntelCache()
            guard verdict.status != .error else { return }
            self.threatVerdicts[ip] = verdict
        }
    }


    public var aiConfigured: Bool {
        guard settings.aiExplanationsEnabled else { return false }
        let provider = settings.aiProvider
        switch provider {
        case .custom: return !settings.aiEndpointURL.trimmingCharacters(in: .whitespaces).isEmpty
        case .apple: return AppleOnDeviceModel.unavailableReason == nil
        default: return !aiModelName.isEmpty && (!provider.needsKey || aiKeyed.contains(provider))
        }
    }

    var aiLeavesMac: Bool {
        switch settings.aiProvider {
        case .apple, .ollama: false
        case .custom: !AlertExplainer.isLoopback(settings.aiEndpointURL)
        default: true
        }
    }

    var aiDestination: String {
        settings.aiProvider == .apple ? tr("Apple on-device model, on this Mac")
            : settings.aiProvider.fixedBaseURL ?? settings.aiEndpointURL
    }

    var aiModelName: String {
        let name = settings.aiProvider == .custom ? settings.aiModel : settings.aiProviderModels[settings.aiProvider.rawValue] ?? ""
        return name.trimmingCharacters(in: .whitespaces)
    }

    func setAIModelName(_ name: String) {
        updateSettings(by: .user) { settings in
            if settings.aiProvider == .custom { settings.aiModel = name } else { settings.aiProviderModels[settings.aiProvider.rawValue] = name }
        }
    }

    static func keyID(_ provider: AIProvider) -> UUID {
        let index = AIProvider.allCases.firstIndex(of: provider) ?? 0
        return UUID(uuid: (0xA1, 0x9E, 0x7A, 0x10, 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0, 0, 0, UInt8(index)))
    }

    func useAIKeys(_ store: any FeedCredentialStore) {
        aiCredentials = store
        aiKeyed = Set(AIProvider.allCases.filter { $0.needsKey && !(store.apiKey(for: Self.keyID($0)) ?? "").isEmpty })
    }

    func chooseThreatProvider(_ provider: ThreatIntelProvider) {
        guard provider != settings.threatIntelProvider else { return }
        updateSettings(by: .user) { $0.chooseThreatIntelProvider(provider) }
    }

    func setAIKey(_ key: String, for provider: AIProvider) {
        let key = key.trimmingCharacters(in: .whitespacesAndNewlines)
        aiModelProblem = nil
        guard !key.isEmpty else {
            aiCredentials.removeAPIKey(for: Self.keyID(provider))
            aiKeyed.remove(provider)
            return
        }
        do {
            try aiCredentials.setAPIKey(key, for: Self.keyID(provider))
            aiKeyed.insert(provider)
        } catch {
            aiModelProblem = tr("The key could not be saved to the Keychain.")
        }
    }

    func aiKey(for provider: AIProvider) -> String {
        provider.needsKey ? aiCredentials.apiKey(for: Self.keyID(provider)) ?? "" : ""
    }

    func loadAIModels() async {
        let provider = settings.aiProvider
        aiModelProblem = nil
        do {
            aiModelChoices[provider] = try await aiExplainer.models(provider: provider, baseURL: settings.aiEndpointURL,
                                                                   apiKey: aiKey(for: provider))
        } catch {
            aiModelProblem = error.localizedDescription
        }
    }

    public func aiExplanation(for id: String) -> String? { aiExplanations[id] }
    public func aiBusy(for id: String) -> Bool { aiBusyIDs.contains(id) }

    public func askAIAbout(connection: Connection, id: String) { askAI(id: id, facts: connectionFacts(connection)) }
    public func askAIAbout(alert: PendingAlert, id: String) {
        aiHeardChecks[id] = checkFacts(for: alert)
        askAI(id: id, facts: alertFacts(alert), system: Self.alertPrompt)
    }
    public func askAIAbout(rule: Rule) { askAI(id: Self.aiRuleID(rule), facts: ruleFacts(rule), system: Self.rulePrompt) }
    public static func aiRuleID(_ rule: Rule) -> String { "rule:\(rule.id.uuidString)" }

    public func clearAIExplanation(for id: String) { aiExplanations.removeValue(forKey: id); aiRecommendations.removeValue(forKey: id) }

    public func aiRecommendation(for id: String) -> AIRecommendation? { aiRecommendations[id] }

    public func connectionForGraphHost(_ host: String) -> Connection? {
        connections.filter { $0.endpoint.displayHost == host }.max { $0.lastSeen < $1.lastSeen }
    }

    public func blockGraphHost(_ id: String, ips: [String]) {
        guard ips.contains(id) else { blockHost(id); return }
        for ip in ips where CIDR(ip) != nil { blockHost(ip) }
    }

    public func askAIAboutPCAP(file: String, digest: String) { askAI(id: "pcap:\(file)", facts: digest) }

    func askAIAboutCapture(file: String, analysis: CaptureAnalysis) {
        askAIAboutPCAP(file: file, digest: analysis.digest(includingText: !aiLeavesMac))
    }

    private static let connectionPrompt = """
        You are a security assistant inside eNGF, a personal firewall. Explain the connection \
        in two or three short sentences: what it most likely is, whether it looks risky, and what \
        the user could check or do. Plain language, no preamble, no lists.
        Finish with one final line exactly: RECOMMENDATION: block|allow|monitor|log|none, picking \
        the single most sensible action (block = deny it, allow = keep it, monitor = allow it but ask again \
        each time, log = nothing to do but record it, none = leave it alone). Your text and this line must agree. \
        Addresses of big shared clouds (Google, Amazon, Microsoft, Cloudflare) are often flagged by reputation \
        services because of other tenants, so weigh that.
        """

    static let alertPrompt = """
        You are a security assistant inside eNGF, a personal firewall. A connection is waiting for the user's answer. \
        Say in two or three short sentences what it most likely is and whether it looks risky. Plain language, no \
        preamble, no lists.
        Finish with one final line exactly: RECOMMENDATION: allow|block|monitor, always picking one of the three \
        (monitor = allow it this time and ask again). Your text and this line must agree. Addresses of big shared \
        clouds (Google, Amazon, Microsoft, Cloudflare) are often flagged by reputation services because of other \
        tenants, so weigh that. When the services disagree, say so and which answer you give more weight, and why.
        """

    static let reportPrompt = """
        You are a security assistant inside eNGF, a personal firewall. The user looked up an address, domain or URL at \
        VirusTotal. Judge the result in two or three short sentences: how worrying it is, what the detections or the owner \
        suggest, and what to do about the address and the application if one is given. Detections by a few obscure engines \
        are often false alarms. Plain language, no preamble, no lists.
        Finish with one final line exactly: RECOMMENDATION: block|allow|monitor|log|none, picking \
        the single most sensible action (block = deny it, allow = keep it, monitor = allow it but ask again \
        each time, log = nothing to do but record it, none = leave it alone). Your text and this line must agree. \
        Addresses of big shared clouds (Google, Amazon, Microsoft, Cloudflare) are often flagged by reputation \
        services because of other tenants, so weigh that.
        """

    static let ruleVerdictLine = """
        Finish with one final line exactly: RECOMMENDATION: keep|disable|delete, picking the single most sensible \
        step for the rule (disable = turn it off but keep it). Your text and this line must agree.
        """

    private static let rulePrompt = """
        You are a security assistant inside eNGF, a personal firewall. Review the rule in two or three short \
        sentences: what it allows or blocks, whether it is broader than it needs to be, and whether it looks \
        unused or redundant from its activity. Plain language, no preamble, no lists.
        """ + "\n" + ruleVerdictLine

    private func ruleFacts(_ rule: Rule) -> String {
        var lines = [
            "Rule: \(ruleSentence(rule))",
            "Action: \(rule.action.title)",
            "Enabled: \(rule.isEnabled ? "yes" : "no")",
            "Expires: \(rule.lifetime == .forever ? "never" : rule.lifetime.title)",
            "Matches so far: \(rule.matchCount)",
            "Last match: \(rule.lastMatchedAt == nil ? "never" : Formatting.relativeTime(from: rule.lastMatchedAt))",
            "Created: \(Formatting.shortDate(rule.createdAt))",
        ]
        if !rule.notes.isEmpty { lines.append("Notes: \(Self.oneLine(rule.notes, limit: 1_000))") }
        return lines.joined(separator: "\n")
    }

    func askAI(id: String, facts written: @autoclosure () -> String, system: String? = nil) {
        guard aiConfigured, !aiBusyIDs.contains(id) else { return }
        let facts = Self.sanitizedFacts(Localization.inEnglish { written() })
        let system = (system ?? Self.connectionPrompt) + "\n" + AlertExplainer.untrustedDataInstruction
        let review = settings.reviewsAIRequests ? aiRequestReview : nil
        let shown = AIRequest(endpoint: aiDestination, model: aiModelName, instructions: system, facts: facts)
        aiBusyIDs.insert(id)
        let endpoint = settings.aiEndpointURL
        let model = aiModelName
        let provider = settings.aiProvider
        let key = aiKey(for: provider)
        let explainer = aiExplainer
        Task { @MainActor [weak self] in
            defer { self?.aiBusyIDs.remove(id) }
            if let review, !review(shown) { return }
            let request = ChatCompletion(model: model, messages: [
                .init(role: "system", content: system),
                .init(role: "user", content: facts),
            ])
            do {
                let raw = try await explainer.complete(request, baseURL: endpoint, provider: provider, apiKey: key)
                let (text, recommendation) = AlertExplainer.parseReply(raw)
                self?.aiExplanations[id] = text
                self?.aiRecommendations[id] = recommendation == AIRecommendation.none ? nil : recommendation
            } catch {
                self?.aiExplanations[id] = tr("The model did not answer: \(error.localizedDescription)")
            }
        }
    }

    func connectionFacts(_ c: Connection) -> String {
        var lines = [
            "App: \(Self.oneLine(c.app.name))",
            "To: \(Self.oneLine(c.endpoint.displayHost)) port \(c.servicePort) (\(c.endpoint.transport.title), \(c.direction.title))",
            "Verdict at the time: \(c.wasRefused ? "blocked by eNGF" : "allowed")",
            "Bytes: sent \(c.bytesSent), received \(c.bytesReceived)",
        ]
        if let geo = c.endpoint.geo, !geo.isLocal { lines.append("Where: \(Self.oneLine(geo.city.isEmpty ? geo.country : geo.city)), \(Self.oneLine(geo.country))") }
        if let shodan = shodanReports[c.endpoint.ip] { lines.append(Self.oneLine(shodan.summary, limit: 1_000)) }
        if let censys = censysReports[c.endpoint.ip] { lines.append(Self.oneLine(censys.summary, limit: 1_000)) }
        if let target = Self.urlscanTarget(host: c.endpoint.host, ip: c.endpoint.ip), let report = urlscanReports[target] {
            lines.append(Self.oneLine(report.summary, limit: 1_000))
        }
        if let host = c.endpoint.host, let domain = Self.trancoDomain(of: host), let rank = trancoRanks[domain] { lines.append(Self.oneLine(rank.summary, limit: 1_000)) }
        let answers = reputationFacts(forIP: c.endpoint.ip)
        if !answers.isEmpty {
            lines.append(Self.oneLine(answers, limit: 1_000))
        } else if let verdict = threatVerdicts[c.endpoint.ip] {
            lines.append("Reputation (\(verdict.provider.title)): \(verdict.status.rawValue), \(Self.oneLine(verdict.detail))")
        }
        return lines.joined(separator: "\n")
    }

    static func startFacts(of a: PendingAlert) -> [String] {
        let pid = a.pid.flatMap { pid in ProcessChain.startTime(of: pid).flatMap { $0 <= a.createdAt ? pid : nil } }
        var lines: [String] = []
        if let command = pid.flatMap(ProcessChain.commandLine(pid:)) {
            lines.append("Command line (chosen by whoever started the program): \(oneLine(command))")
        }
        let chain = a.app.ancestors?.map(\.path) ?? pid.map(ProcessChain.parents(of:)) ?? []
        if !chain.isEmpty { lines.append("Started from, nearest first: \(oneLine(chain.joined(separator: ", ")))") }
        return lines
    }

    static func oneLine(_ text: String) -> String { oneLine(text, limit: 500) }

    static func oneLine(_ text: String, limit: Int) -> String {
        String(text.components(separatedBy: .controlCharacters.union(.newlines)).joined(separator: " ")
            .replacingOccurrences(of: NSHomeDirectory(), with: "~")
            .prefix(max(0, limit)))
    }

    static func sanitizedFacts(_ facts: String) -> String {
        AlertExplainer.telemetry(facts.split(separator: "\n", omittingEmptySubsequences: false)
            .map { oneLine(String($0), limit: 1_000) }.joined(separator: "\n"))
    }

    func alertFacts(_ a: PendingAlert) -> String {
        let insight = alertInsight(for: a)
        var lines = [
            "App: \(Self.oneLine(a.app.name))",
            "Wants: \(Self.oneLine(a.endpoint.displayHost)) port \(a.endpoint.servicePort(a.direction)) (\(a.endpoint.transport.title), \(a.direction.title))",
            "Attempts so far: \(a.attemptCount)",
            "Address: \(a.endpoint.ip)",
            "Signature: \(Self.oneLine(a.app.signing.summary))",
        ]
        if let name = insight.reverseName { lines.append("Reverse DNS name (chosen by the address owner): \(Self.oneLine(name))") }
        if let owner = insight.owner { lines.append("Network the address is in (may be a provider that serves many sites): \(Self.oneLine(owner.organization)), AS\(owner.number)") }
        if let match = insight.tracker { lines.append(match.isListed ? "Known tracker: \(Self.oneLine(match.name)), \(match.tracker.category.title)" : "Service: \(Self.oneLine(match.name)), not listed as a tracker") }
        lines += checkFacts(for: a)
        if settings.aiIncludesCommandLine { lines += Self.startFacts(of: a) }
        if let geo = a.endpoint.geo, !geo.isLocal { lines.append("Where: \(Self.oneLine(geo.city.isEmpty ? geo.country : geo.city)), \(Self.oneLine(geo.country))") }
        return lines.joined(separator: "\n")
    }
}
