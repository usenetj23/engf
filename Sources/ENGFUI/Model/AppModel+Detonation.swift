import AppKit
import ENGFCore

public struct Handoff: Equatable, Sendable {
    public var capture: URL
    public var report: Detonation.Report?
    public var isRunning = false
}

extension AppModel {
    public func handOff(_ alert: SecurityAlert) async {
        guard let folder = detonationFolder, handoffs[alert.id]?.isRunning != true else { return }
        let capture: URL
        do {
            guard let written = try Detonation.capture(alert, connections: connections, in: folder) else {
                fail("Nothing to capture", "No recorded connection leads to \(alert.entity).")
                return
            }
            capture = written
        } catch {
            fail("Couldn’t write the capture", error.localizedDescription)
            return
        }
        let analyzer = settings.detonationAnalyzerPath
        let isTool = !analyzer.isEmpty && captureApp == nil
        handoffs[alert.id] = Handoff(capture: capture, isRunning: isTool)
        auditLog?.append("capture", "\(alert.id) \(capture.lastPathComponent)")
        if captureApp != nil { openCaptures([capture]) }
        guard isTool else { return }
        let report = await Detonation.analyze(with: analyzer, capture: capture)
        handoffs[alert.id] = Handoff(capture: capture, report: report)
        auditLog?.append("analyzed", "\(alert.id) exit \(report.exitCode.map(String.init) ?? "none")")
    }

    var captureApp: URL? {
        let url = URL(fileURLWithPath: settings.detonationAnalyzerPath)
        return settings.detonationAnalyzerPath.hasPrefix("/") && url.pathExtension == "app" ? url : nil
    }

    func openCaptures(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        guard let app = captureApp else {
            for url in urls { NSWorkspace.shared.open(url) }
            return
        }
        Task {
            do { _ = try await NSWorkspace.shared.open(urls, withApplicationAt: app, configuration: NSWorkspace.OpenConfiguration()) }
            catch { fail("Couldn’t open the capture in \(app.deletingPathExtension().lastPathComponent)", error.localizedDescription) }
        }
    }

    func sinkholeDomains() -> [String] { sinkholeNames().blocked }

    func sinkholeListGroups() -> [DNSListGroup] { sinkholeNames().groups }

    func sinkholeNames() -> (blocked: [String], groups: [DNSListGroup]) {
        var blocked = Set<String>()
        var groups: [(list: Blocklist, answer: BlocklistDNSAnswer, names: Set<String>)] = []
        let scheduled = listSchedules
        for list in enforcedBlocklists.sorted(by: { $0.sortOrder < $1.sortOrder })
        where list.status != .off && scheduled[list.id] == nil {
            let domains = list.entries.lazy.filter { $0.kind == .domain }.map { String($0.value.dropFirst(2)) }
            if let answer = list.isReportOnly ? .reportOnly : list.dnsAnswer {
                groups.append((list, answer, Set(domains)))
            } else {
                blocked.formUnion(domains)
            }
        }
        var allowed: [String] = []
        let now = clock()
        for rule in enforcedRules where rule.isEnabled && !rule.lifetime.isExpired(at: now) {
            switch (rule.action, rule.condition.server) {
            case (let action, .domain(let name)) where action == .allow || rule.scheduledAction == .allow,
                 (let action, .host(let name)) where action == .allow || rule.scheduledAction == .allow:
                allowed.append(DomainName.normalize(name))
            case (.deny, .domain(let name)) where rule.condition == RuleCondition(server: rule.condition.server, direction: rule.condition.direction)
                && rule.scheduleID == nil && rule.sectionScheduleID == nil:
                blocked.insert(DomainName.normalize(name))
            default: break
            }
        }
        for name in allowed {
            var labels = name.split(separator: ".")
            while !labels.isEmpty {
                let suffix = labels.joined(separator: ".")
                blocked.remove(suffix)
                for i in groups.indices { groups[i].names.remove(suffix) }
                labels.removeFirst()
            }
        }
        var budget = DNSFirewallPolicy.maxBlockedSuffixes
        let kept = Array(blocked.sorted().prefix(budget))
        budget -= kept.count
        var listGroups: [DNSListGroup] = []
        let ordered = groups.filter { $0.answer != .reportOnly } + groups.filter { $0.answer == .reportOnly }
        for group in ordered where !group.names.isEmpty && budget > 0 {
            let names = Array(group.names.sorted().prefix(budget))
            budget -= names.count
            listGroups.append(DNSListGroup(list: group.list.name, answer: group.answer, suffixes: names))
        }
        return (kept, listGroups)
    }

    func refreshSinkholeIfNeeded() {
        guard settings.dnsProtectionEnabled, settings.dnsSinkholeBlocklists else { return }
        let names = sinkholeNames()
        guard names.blocked != sentSinkholeDomains || names.groups != sentSinkholeGroups else { return }
        refreshDNSResolver()
    }
}
