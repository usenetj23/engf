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
        let lists = sinkholeListNames()
        var allowed: [String] = [], denied: [String] = []
        let now = clock()
        for rule in enforcedRules where rule.isEnabled && !rule.lifetime.isExpired(at: now) {
            switch (rule.action, rule.condition.server) {
            case (let action, .domain(let name)) where action == .allow || rule.scheduledAction == .allow,
                 (let action, .host(let name)) where action == .allow || rule.scheduledAction == .allow:
                allowed.append(DomainName.normalize(name))
            case (.deny, .domain(let name)) where rule.condition == RuleCondition(server: rule.condition.server, direction: rule.condition.direction)
                && rule.scheduleID == nil && rule.sectionScheduleID == nil:
                denied.append(DomainName.normalize(name))
            default: break
            }
        }
        var spared = Set<String>()
        for name in allowed {
            var labels = name.split(separator: ".")
            while !labels.isEmpty {
                spared.insert(labels.joined(separator: "."))
                labels.removeFirst()
            }
        }
        var budget = DNSFirewallPolicy.maxBlockedSuffixes
        let kept = lists.blocked.changed(adding: Set(denied), removing: spared, limit: budget)
        budget -= kept.count
        var listGroups: [DNSListGroup] = []
        let ordered = lists.groups.filter { $0.answer != .reportOnly } + lists.groups.filter { $0.answer == .reportOnly }
        for group in ordered where budget > 0 {
            let names = group.names.changed(removing: spared, limit: budget)
            guard !names.isEmpty else { continue }
            budget -= names.count
            listGroups.append(DNSListGroup(list: group.list, answer: group.answer, suffixes: names))
        }
        return (kept, listGroups)
    }

    private func sinkholeListNames() -> SinkholeListNames {
        let scheduled = listSchedules
        let lists = enforcedBlocklists.sorted { $0.sortOrder < $1.sortOrder }.filter { $0.status != .off && scheduled[$0.id] == nil }
        let key = lists.map { SinkholeListNames.Key(version: $0.version, name: $0.name, answer: $0.isReportOnly ? .reportOnly : $0.dnsAnswer) }
        if let known = sinkholeLists, known.key == key { return known }
        var blocked = Set<String>()
        var groups: [SinkholeListNames.Group] = []
        for (list, key) in zip(lists, key) {
            let domains = list.entries.lazy.filter { $0.kind == .domain }.map { String($0.value.dropFirst(2)) }
            if let answer = key.answer {
                groups.append(.init(list: list.name, answer: answer, names: Set(domains).sorted()))
            } else {
                blocked.formUnion(domains)
            }
        }
        let names = SinkholeListNames(key: key, blocked: blocked.sorted(), groups: groups)
        sinkholeLists = names
        return names
    }

    func refreshSinkholeIfNeeded() {
        guard settings.dnsProtectionEnabled, settings.dnsSinkholeBlocklists else { return }
        let names = sinkholeNames()
        guard names.blocked != sentSinkholeDomains || names.groups != sentSinkholeGroups else { return }
        refreshDNSResolver()
    }
}

struct SinkholeListNames {
    struct Key: Equatable {
        var version: BlocklistVersion
        var name: String
        var answer: BlocklistDNSAnswer?
    }
    struct Group {
        var list: String
        var answer: BlocklistDNSAnswer
        var names: [String]
    }
    var key: [Key]
    var blocked: [String]
    var groups: [Group]
}

extension [String] {
    fileprivate func changed(adding added: Set<String> = [], removing removed: Set<String>, limit: Int) -> [String] {
        var names = self
        for name in added {
            let place = names.place(of: name)
            if !names.indices.contains(place) || names[place] != name { names.insert(name, at: place) }
        }
        for name in removed {
            let place = names.place(of: name)
            if names.indices.contains(place), names[place] == name { names.remove(at: place) }
        }
        return names.count > limit ? Array(names.prefix(limit)) : names
    }

    private func place(of name: String) -> Int {
        var low = 0, high = count
        while low < high {
            let middle = (low + high) / 2
            if self[middle] < name { low = middle + 1 } else { high = middle }
        }
        return low
    }
}
