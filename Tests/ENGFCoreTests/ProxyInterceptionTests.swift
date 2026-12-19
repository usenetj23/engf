import Testing
@testable import ENGFCore

@Suite("Transparent proxy interception") struct ProxyInterceptionTests {
    @Test func interceptsOnlyAfterTheSettingsApply() {
        var state = ProxyInterception()
        #expect(!state.isIntercepting)
        let start = state.starting()
        #expect(!state.isIntercepting, "the settings are not applied yet")
        state.settingsApplied(start: start, failed: false)
        #expect(state.isIntercepting)
    }

    @Test func anErrorStopOrRestartEndsIt() {
        var state = ProxyInterception()
        let failing = state.starting()
        state.settingsApplied(start: failing, failed: true)
        #expect(!state.isIntercepting)

        let start = state.starting()
        state.settingsApplied(start: start, failed: false)
        state.stopped()
        #expect(!state.isIntercepting)

        let again = state.starting()
        state.settingsApplied(start: again, failed: false)
        _ = state.starting()
        #expect(!state.isIntercepting, "a restart waits for its own settings")
    }

    @Test func aLateCompletionOfAnEarlierStartChangesNothing() {
        var state = ProxyInterception()
        let first = state.starting()
        state.stopped()
        state.settingsApplied(start: first, failed: false)
        #expect(!state.isIntercepting, "after a stop")
        let second = state.starting()
        state.settingsApplied(start: first, failed: false)
        #expect(!state.isIntercepting, "from the start before")
        state.settingsApplied(start: second, failed: false)
        #expect(state.isIntercepting)
    }
}
