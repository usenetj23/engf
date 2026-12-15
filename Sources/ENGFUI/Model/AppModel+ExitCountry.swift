import Foundation
import ENGFCore

extension AppModel {
    public var usesExitCountry: Bool { rules.contains { $0.isEnabled && $0.exitCountry != nil } }

    public var exitReading: ExitReading? { exitReadings[RuleEngine.Configuration.defaultExitKey].flatMap { $0.address.isEmpty ? nil : $0 } }

    public var exitStatusText: String {
        guard usesExitCountry else { return "Not used, no rule has an exit country" }
        guard let reading = exitReading else { return exitLookupFailed ? "Unknown, the lookup failed" : "Looking up" }
        guard let code = reading.country else { return "Unknown country" }
        return CountryCatalog.name(of: code)
    }

    func exitInterfaceNames() -> [String] {
        guard settings.exitLookupSource == .openDNS else { return [] }
        var names = Set<String>()
        for rule in rules where rule.isEnabled && rule.exitCountry != nil {
            switch rule.condition.interface {
            case .any: break
            case .named(let name): if network.interfaces.contains(where: { $0.name == name }) { names.insert(name) }
            case .kind(let kind): names.formUnion(network.interfaces.filter { $0.kind == kind }.map(\.name))
            }
        }
        return names.sorted()
    }

    public func restartExitLookup() {
        exitPlanner = ExitRefreshPlanner()
        exitRefreshCheck()
    }

    func exitNetworkChanged() {
        guard networkReported else { return }
        if !exitReadings.isEmpty, exitReadingKey != network.pathKey {
            exitReadings = [:]
            exitReadingKey = nil
            exitLookupFailed = false
            pushConfiguration()
        } else {
            exitRefreshCheck()
        }
    }

    func exitRefreshCheck(now: Date? = nil) {
        guard usesExitCountry else {
            stopExitLookups()
            return
        }
        guard networkReported, exitPlanner.isDue(now: now ?? clock(), networkKey: network.pathKey, isUsed: true) else { return }
        startExitLookup()
    }

    private func stopExitLookups() {
        exitLookupTask?.cancel(); exitLookupTask = nil
        exitTimer?.cancel(); exitTimer = nil
        exitGeneration += 1
        _ = exitPlanner.isDue(now: clock(), networkKey: "", isUsed: false)
        exitLookupFailed = false
        guard !exitReadings.isEmpty else { return }
        exitReadings = [:]
        exitReadingKey = nil
        pushConfiguration()
    }

    private func startExitLookup() {
        exitLookupTask?.cancel()
        exitGeneration += 1
        let generation = exitGeneration, key = network.pathKey
        let source = settings.exitLookupSource, url = settings.exitLookupURL
        let interfaces: [String?] = [nil] + exitInterfaceNames()
        let lookup = exitLookup, geo = geoIP
        let country: @Sendable (String) -> String? = { address in
            guard let location = geo?.lookup(ip: address), !location.isLocal, location.countryCode.count == 2,
                  location.countryCode != "??" else { return nil }
            return location.countryCode.uppercased()
        }
        exitLookupTask = Task { [weak self] in
            var found: [String: ExitReading] = [:]
            for interface in interfaces {
                if Task.isCancelled { return }
                let slot = interface ?? RuleEngine.Configuration.defaultExitKey
                do {
                    var reading = try await lookup.read(source: source, url: url, interface: interface, now: Date(), country: country)
                    reading.at = Date()
                    found[slot] = reading
                } catch {
                    if interface != nil { found[slot] = ExitReading(address: "", country: nil, at: Date()) }
                }
            }
            self?.exitLookupFinished(found, generation: generation, key: key)
        }
    }

    private func exitLookupFinished(_ found: [String: ExitReading], generation: Int, key: String) {
        guard generation == exitGeneration, key == network.pathKey else { return }
        exitLookupTask = nil
        let succeeded = found[RuleEngine.Configuration.defaultExitKey] != nil
        exitPlanner.finished(succeeded: succeeded)
        exitLookupFailed = !succeeded
        let before = exitReadings.mapValues { $0.country ?? "" }
        let previous = exitReading?.country
        exitReadings = found
        exitReadingKey = key
        let changed = found.mapValues({ $0.country ?? "" }) != before
        if changed {
            let now = exitReading?.country
            if previous != now || before.isEmpty {
                let name: (String?) -> String = { $0.map { CountryCatalog.name(of: $0) } ?? "unknown" }
                auditLog?.append("exit country", "Exit country \(before.isEmpty ? "found" : "changed from \(name(previous)) to") \(name(now))")
            }
        }
        if changed {
            pushConfiguration()
        } else if succeeded, let backend, !storeUnreadable {
            let config = engineConfiguration
            Task { await backend.apply(configuration: config) }
        }
        scheduleExitRefresh(after: succeeded ? ExitRefreshPlanner.interval : ExitRefreshPlanner.retryAfterFailure)
    }

    private func scheduleExitRefresh(after seconds: TimeInterval) {
        exitTimer?.cancel()
        exitTimer = Task { [weak self] in
            try? await Task.sleep(for: .seconds(seconds))
            guard !Task.isCancelled else { return }
            self?.exitRefreshCheck()
        }
    }
}
