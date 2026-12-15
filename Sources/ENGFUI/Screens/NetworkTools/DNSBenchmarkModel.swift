import Foundation
import Observation
import ENGFCore

@Observable
final class DNSBenchmarkModel {
    private(set) var systemResolvers: [String] = []
    var customAddresses: [String] = []
    var newAddress = ""
    var rejectedAddress: String?
    var excluded: Set<String> = []
    var includesConnectTime = true
    private(set) var results: [DNSBenchmarkResult] = []
    private(set) var isRunning = false
    private(set) var finished = 0
    private(set) var total = 0
    private var task: Task<Void, Never>?
    private var isStopping = false

    var candidates: [DNSBenchmarkCandidate] {
        DNSBenchmarkCandidate.build(systemResolvers: systemResolvers, custom: customAddresses).candidates
    }

    var chosen: [DNSBenchmarkCandidate] { candidates.filter { !excluded.contains($0.id) } }

    func refreshSystemResolvers() {
        let current = SystemNetwork.current().resolvers
        if current != systemResolvers { systemResolvers = current }
    }

    func addNewAddress() {
        let text = newAddress.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        let parsed = DNSBenchmarkCandidate.build(systemResolvers: [], presets: [], publicResolvers: [], custom: [text])
        guard parsed.rejected.isEmpty, let candidate = parsed.candidates.first else {
            rejectedAddress = text
            return
        }
        rejectedAddress = nil
        newAddress = ""
        if !candidates.contains(where: { $0.id.lowercased() == candidate.id.lowercased() }) { customAddresses.append(text) }
    }

    func removeCustom(_ candidate: DNSBenchmarkCandidate) {
        customAddresses.removeAll { DNSBenchmarkCandidate.build(systemResolvers: [], presets: [], publicResolvers: [], custom: [$0]).candidates.first?.id == candidate.id }
        excluded.remove(candidate.id)
    }

    func isChosen(_ candidate: DNSBenchmarkCandidate) -> Bool { !excluded.contains(candidate.id) }

    func setChosen(_ candidate: DNSBenchmarkCandidate, _ chosen: Bool) {
        if chosen { excluded.remove(candidate.id) } else { excluded.insert(candidate.id) }
    }

    func run() {
        refreshSystemResolvers()
        let selection = chosen
        guard !isRunning, !selection.isEmpty else { return }
        results = []
        finished = 0
        total = selection.count
        isRunning = true
        isStopping = false
        let benchmark = DNSBenchmark(connector: includesConnectTime ? NetworkBenchmarkConnector() : nil)
        task = Task { [weak self] in
            _ = await benchmark.run(selection) { result in
                Task { @MainActor in self?.record(result) }
            }
            await MainActor.run { self?.finish() }
        }
    }

    func stop() {
        isStopping = true
        task?.cancel()
    }

    private func record(_ result: DNSBenchmarkResult) {
        guard !isStopping else { return }
        results.append(result)
        finished += 1
    }

    private func finish() {
        isRunning = false
        task = nil
    }
}
