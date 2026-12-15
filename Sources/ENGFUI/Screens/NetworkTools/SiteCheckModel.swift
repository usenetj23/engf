import Foundation
import Observation
import ENGFCore

@Observable
final class SiteCheckModel {
    var host = ""
    private(set) var steps: [SiteCheckStep] = []
    private(set) var conclusion: String?
    private(set) var isRunning = false
    private var task: Task<Void, Never>?

    var normalizedHost: String? { Self.normalize(host) }

    static func normalize(_ text: String) -> String? {
        var value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if let range = value.range(of: "://") { value = String(value[range.upperBound...]) }
        if let slash = value.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { value = String(value[..<slash]) }
        if let at = value.lastIndex(of: "@") { value = String(value[value.index(after: at)...]) }
        if !value.hasPrefix("["), value.filter({ $0 == ":" }).count == 1, let colon = value.firstIndex(of: ":") { value = String(value[..<colon]) }
        value = DomainName.normalize(value)
        if let literal = SiteCheck.literalAddress(value) { return literal }
        return DomainName.isValid(value) ? value : nil
    }

    func run(model: AppModel) {
        guard !isRunning, let host = normalizedHost else { return }
        steps = []
        conclusion = nil
        isRunning = true
        task = Task { [weak self] in
            let report = await model.runSiteCheck(host: host) { step in
                Task { @MainActor in self?.steps.append(step) }
            }
            await MainActor.run {
                guard let self else { return }
                self.steps = report.steps
                self.conclusion = report.conclusion
                self.isRunning = false
            }
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        isRunning = false
    }
}
