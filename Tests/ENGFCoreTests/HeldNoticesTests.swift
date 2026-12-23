import Foundation
import Testing
@testable import ENGFCore

@Suite("Held notices") struct HeldNoticesTests {
    private func fault(_ kind: ConfigurationFault.Kind, _ reason: String) -> FilterIPC.Event {
        .configurationFault(ConfigurationFault(kind: kind, reason: reason, at: Date(timeIntervalSince1970: 0)))
    }

    @Test func faultsAreKeptApartNewestPerKindAndOtherEventsAreNot() {
        var notices = HeldNotices()
        let kept = [notices.keep(.closed(id: "a", at: Date())), notices.keep(fault(.blocklistsMissing, "first")),
                    notices.keep(fault(.notSaved, "disk")), notices.keep(fault(.blocklistsMissing, "second"))]
        #expect(kept == [false, true, true, true])
        let taken = notices.take()
        #expect(taken.count == 2)
        if case .configurationFault(let last) = taken.last { #expect(last.reason == "second") } else { Issue.record("not a fault") }
        #expect(notices.isEmpty)
    }
}
