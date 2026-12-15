import Foundation
import ENGFCore

public enum DiagnosticCheck: String, CaseIterable, Sendable {
    case prompt, filter, lockdown, canary, honeyPort, dnsBlocking, systemDNS, geolocation, networkOwners, audit

    public var title: String {
        switch self {
        case .prompt: "Connection prompt"
        case .filter: "Filter extension"
        case .lockdown: "Lockdown decision"
        case .canary: "Canary detection"
        case .honeyPort: "Decoy port detection"
        case .dnsBlocking: "DNS blocking"
        case .systemDNS: "System name lookup"
        case .geolocation: "Country database"
        case .networkOwners: "Network owner database"
        case .audit: "Audit log"
        }
    }
}

extension AppModel {
    private static let testAddress = "192.0.2.1"

    public func showTestAlert() {
        guard let alertQueue else { return }
        let app = AppIdentity(name: "eNGF test", bundleID: "io.github.usenetj23.engf.selftest", path: "/Applications/eNGF.app", signing: .apple)
        let alert = PendingAlert(app: app, endpoint: Endpoint(host: "test.invalid", ip: Self.testAddress, port: 443, transport: .tcp))
        testAlertIDs.insert(alert.id)
        diagnostics[.prompt] = nil
        alertQueue.enqueue(alert)
    }

    func answeredTestAlert(_ alert: PendingAlert, decision: AlertDecision) -> Bool {
        guard testAlertIDs.remove(alert.id) != nil else { return false }
        _ = alertQueue?.resolve(alert)
        diagnostics[.prompt] = DiagnosticOutcome(passed: true, detail: "Answered with \(decision.action.title), \(decision.remember.title)")
        return true
    }

    public func runDiagnostics(reachesNetwork: Bool = true) async {
        diagnostics[.filter] = filterDiagnostic()
        diagnostics[.lockdown] = SelfTest.lockdown()
        diagnostics[.canary] = SelfTest.canary()
        diagnostics[.honeyPort] = SelfTest.honeyPort()
        diagnostics[.dnsBlocking] = await SelfTest.dnsBlocking()
        diagnostics[.geolocation] = geolocationDiagnostic()
        diagnostics[.networkOwners] = ownerDatabase.isLoaded
            ? DiagnosticOutcome(passed: true, detail: "Loaded")
            : DiagnosticOutcome(passed: false, detail: "Not downloaded (Locations, Update Now)")
        switch auditLog?.verify() {
        case .intact(let entries): diagnostics[.audit] = .init(passed: true, detail: "\(entries) entries, chain intact")
        case .broken(let entry): diagnostics[.audit] = .init(passed: false, detail: "Changed at entry \(entry)")
        case nil: diagnostics[.audit] = .init(passed: false, detail: "No audit log in this build")
        }
        guard reachesNetwork else { return }
        let found = await Self.resolves("example.com")
        diagnostics[.systemDNS] = .init(passed: found, detail: found ? "example.com resolved" : "example.com did not resolve")
    }

    private func filterDiagnostic() -> DiagnosticOutcome {
        let healthy = status == .active && extensionHealth.state(now: clock()) == .inSync
        if let fault = extensionHealth.fault { return DiagnosticOutcome(passed: false, detail: fault.summary) }
        return DiagnosticOutcome(passed: healthy, detail: healthy ? "Answering, rules in sync" : status.text)
    }

    private func geolocationDiagnostic() -> DiagnosticOutcome {
        guard let url = geoLibrary?.countryDatabaseURL, let reader = try? MMDBReader(url: url) else {
            return DiagnosticOutcome(passed: false, detail: "None loaded, location rules match nothing")
        }
        let country = CountryDatabaseStore(contentsOf: url).countryCode(ip: "8.8.8.8")
        let built = Formatting.shortDate(reader.metadata.buildEpoch)
        return DiagnosticOutcome(passed: country != nil, detail: country.map { "8.8.8.8 is in \($0), built \(built)" } ?? "No answer for 8.8.8.8")
    }

    private static func resolves(_ name: String) async -> Bool {
        await withCheckedContinuation { continuation in
            Thread.detachNewThread {
                var result: UnsafeMutablePointer<addrinfo>?
                let status = getaddrinfo(name, nil, nil, &result)
                if let result { freeaddrinfo(result) }
                continuation.resume(returning: status == 0)
            }
        }
    }
}
