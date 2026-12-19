import Foundation
import ENGFCore

extension AppModel {
    @discardableResult public func checkMacBenchmark() -> Task<Void, Never>? {
        guard !macBenchmarkRunning, let reader = macBenchmarkReader else { return nil }
        macBenchmarkRunning = true
        return Task { [weak self] in
            let report = await Task.detached(priority: .userInitiated) { reader() }.value
            guard let self else { return }
            if let report { self.macBenchmark = report }
            self.macBenchmarkRunning = false
        }
    }

    func showMacBenchmark(_ report: MacBenchmarkReport) { macBenchmark = report }
}
