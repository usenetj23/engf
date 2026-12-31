import Foundation
import ENGFCore

public enum NewConnectionChoice: CaseIterable, Sendable, Hashable {
    case learn, ask, allow, deny

    var mode: OperatingMode {
        switch self {
        case .learn, .allow: .silentAllow
        case .ask: .alert
        case .deny: .silentDeny
        }
    }
}

public struct FirstRunAnswers: Sendable, Equatable {
    public var connections: NewConnectionChoice
    public var blockTrackers: Bool
    public var listURLs: Set<String>
    public var cityLocations: Bool
    public var topToBottom: Bool?
    public var allowInstalled: Bool

    public init(connections: NewConnectionChoice, blockTrackers: Bool, listURLs: Set<String>, cityLocations: Bool,
                topToBottom: Bool? = nil, allowInstalled: Bool = false) {
        self.allowInstalled = allowInstalled
        self.connections = connections; self.blockTrackers = blockTrackers
        self.listURLs = listURLs; self.cityLocations = cityLocations; self.topToBottom = topToBottom
    }

    private static let offeredNames = ["HaGeZi Multi Light", "HaGeZi Multi Normal", "Steven Black hosts",
                                       "Peter Lowe ad servers", "CERT Polska domains"]

    static var offeredLists: [(name: String, url: String)] {
        offeredNames.compactMap { name in BlocklistSubscription.presets.first { $0.name == name } }
    }
}

extension AppModel {
    static let learningPeriod: TimeInterval = 3 * 86_400

    public func chooseNewConnections(_ choice: NewConnectionChoice) {
        setMode(choice.mode, by: .user)
        guard mode == choice.mode else { return }
        updateSettings { $0.learningUntil = choice == .learn ? clock().addingTimeInterval(Self.learningPeriod) : nil }
    }

    func endLearningIfDue(now: Date) {
        guard let end = settings.learningUntil, now >= end else { return }
        closeLearning(endingAt: end)
        isLearningReviewShown = true
        if mode == .silentAllow { setMode(.alert) }
        guard settings.notificationsEnabled else { return }
        SystemNotifier.post(title: tr("eNGF finished learning"),
                            body: tr("Review what your applications did and choose which of it becomes rules."),
                            category: "learning")
    }

    func closeLearning(endingAt end: Date) {
        updateSettings {
            $0.learningUntil = nil
            $0.learningReviewSince = end.addingTimeInterval(-Self.learningPeriod)
        }
    }

    public func finishFirstRun(_ answers: FirstRunAnswers) {
        chooseNewConnections(answers.connections)
        if let topToBottom = answers.topToBottom { setTopToBottom(topToBottom, by: .app) }
        if trackerListOfferPending {
            if answers.blockTrackers { acceptTrackerListOffer() } else { declineTrackerListOffer() }
        }
        let chosen = FirstRunAnswers.offeredLists.filter { answers.listURLs.contains($0.url) }
        if !chosen.isEmpty { subscribeOneByOne(chosen) }
        if answers.cityLocations { downloadCityDatabase() }
        if answers.allowInstalled { allowInstalledApps() }
        updateSettings { $0.hasCompletedOnboarding = true }
    }

    private func subscribeOneByOne(_ lists: [(name: String, url: String)]) {
        Task {
            var failed: [String] = []
            for list in lists {
                guard let url = URL(string: list.url) else { continue }
                do { try await subscribeToBlocklist(url: url, name: list.name) }
                catch { failed.append("\(list.name): \(error.localizedDescription)") }
            }
            if !failed.isEmpty { fail(tr("Some blocklists were not added"), failed.joined(separator: "\n")) }
        }
    }
}
