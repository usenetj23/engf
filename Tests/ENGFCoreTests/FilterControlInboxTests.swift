import Foundation
import Testing
@testable import ENGFCore

@Suite("Filter control inbox") struct FilterControlInboxTests {
    final class Log: @unchecked Sendable {
        private let lock = NSLock()
        private var entries: [String] = []
        func add(_ entry: String) { lock.withLock { entries.append(entry) } }
        var all: [String] { lock.withLock { entries } }
    }

    private func attach(_ inbox: FilterControlInbox, to log: Log) {
        inbox.attach(onConfiguration: { config, _ in log.add("mode \(config.mode.rawValue)") }, onEnabled: { log.add("enabled \($0)") })
    }

    @Test func settingsSentBeforeTheFilterStartsAreAppliedWhenItAttaches() {
        let inbox = FilterControlInbox()
        let log = Log()
        inbox.receive(FilterConfiguration(mode: .alert))
        inbox.receive(enabled: true)
        #expect(log.all.isEmpty)
        attach(inbox, to: log)
        inbox.waitUntilApplied()
        #expect(log.all == ["enabled true", "mode alert"])
    }

    @Test func onlyTheLatestEarlyValuesAreKept() {
        let inbox = FilterControlInbox()
        let log = Log()
        inbox.receive(FilterConfiguration(mode: .silentAllow))
        inbox.receive(FilterConfiguration(mode: .silentDeny))
        inbox.receive(enabled: true)
        inbox.receive(enabled: false)
        attach(inbox, to: log)
        inbox.waitUntilApplied()
        #expect(log.all == ["enabled false", "mode silentDeny"])
    }

    @Test func valuesAfterAttachGoStraightThroughAndAreNotReplayed() {
        let inbox = FilterControlInbox()
        let log = Log()
        attach(inbox, to: log)
        #expect(log.all.isEmpty)
        inbox.receive(FilterConfiguration(mode: .silentAllow))
        inbox.waitUntilApplied()
        inbox.receive(enabled: false)
        #expect(log.all == ["mode silentAllow", "enabled false"])
    }

    @Test func aSlowConfigurationBlocksNeitherTheSenderNorThePauseAndOnlyTheNewestWaitingOneFollows() {
        let inbox = FilterControlInbox()
        let log = Log()
        let started = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        inbox.attach(onConfiguration: { config, digest in
            if digest == "slow" { started.signal(); release.wait() }
            log.add("mode \(config.mode.rawValue)")
        }, onEnabled: { log.add("enabled \($0)") })
        inbox.receive(FilterConfiguration(mode: .alert), digest: "slow")
        started.wait()
        inbox.receive(FilterConfiguration(mode: .silentAllow))
        inbox.receive(FilterConfiguration(mode: .silentDeny))
        inbox.receive(enabled: false)
        #expect(log.all == ["enabled false"])
        release.signal()
        inbox.waitUntilApplied()
        #expect(log.all == ["enabled false", "mode alert", "mode silentDeny"])
    }
}
