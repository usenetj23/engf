import Foundation
import Observation
import ENGFCore

struct PingSeries: Identifiable {
    let target: PingTarget
    var points: [(second: Int, milliseconds: Double?)] = []
    var id: String { target.id }

    var summary: LatencySummary {
        LatencySummary(samples: points.compactMap(\.milliseconds), failures: points.filter { $0.milliseconds == nil }.count)
    }

    var answered: [(second: Int, milliseconds: Double)] {
        points.compactMap { point in point.milliseconds.map { (point.second, $0) } }
    }
}

@Observable
final class PingModel {
    static let capacity = 600

    var customHost = ""
    private(set) var series: [PingSeries] = []
    private(set) var isRunning = false
    private(set) var errorText: String?
    private var tasks: [Task<Void, Never>] = []

    var isCustomHostValid: Bool { customHost.trimmingCharacters(in: .whitespaces).isEmpty || PingTarget.isIPv4(customHost.trimmingCharacters(in: .whitespaces)) }

    var targets: [PingTarget] {
        let network = SystemNetwork.current()
        return PingTarget.build(gateway: network.gateway, resolvers: network.resolvers, custom: customHost)
    }

    func start() {
        guard !isRunning, isCustomHostValid else { return }
        let chosen = targets
        series = chosen.map { PingSeries(target: $0) }
        errorText = nil
        isRunning = true
        tasks = chosen.map { target in
            Task { [weak self] in
                let began = Date()
                do {
                    try await PingSession.run(target: target) { sample in
                        let second = Int(Date().timeIntervalSince(began))
                        Task { @MainActor in self?.record(sample, second: second, for: target) }
                    }
                } catch is CancellationError {
                } catch {
                    await MainActor.run { self?.errorText = tr("Could not send a ping to \(target.address).") }
                }
            }
        }
    }

    func stop() {
        tasks.forEach { $0.cancel() }
        tasks = []
        isRunning = false
    }

    private func record(_ sample: PingSample, second: Int, for target: PingTarget) {
        guard isRunning, let index = series.firstIndex(where: { $0.target == target }) else { return }
        series[index].points.append((second, sample.milliseconds))
        if series[index].points.count > Self.capacity { series[index].points.removeFirst() }
    }
}
