import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@Suite("Monitor grouping and periods") @MainActor struct MonitorNetworkGroupingTests {
    @Test(arguments: [("192.168.1.10", "local"), ("fe80::1", "local"), ("224.0.0.251", "local"),
                      ("93.184.216.34", "internet"), ("2606:4700::1111", "internet"), ("", "internet")])
    func addressesFallInTheirNetwork(address: String, key: String) {
        #expect(ConnectionGrouping.networkKey(Endpoint(host: nil, ip: address, port: 443, transport: .tcp)) == key)
    }

    @Test func aPeriodFromNowStaysOpen() {
        let start = Date(timeIntervalSince1970: 1_800_000_000)
        let span = TimeSpan.from(start)
        #expect(TimeSpan.touches(span, first: start, last: start.addingTimeInterval(86_400)))
        #expect(!TimeSpan.touches(span, first: start.addingTimeInterval(-20), last: start.addingTimeInterval(-10)))
        #expect(TimeSpan.text(span).hasPrefix("since "))
    }
}
