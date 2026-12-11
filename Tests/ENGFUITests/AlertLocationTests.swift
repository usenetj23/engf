import Foundation
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor struct AlertLocationTests {
    @Test func anAlertShowsWhereTheAddressIs() throws {
        let library = GeoIPLibrary(userFolder: FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString),
                                   bundledFiles: [CountryDatabaseModelTests.bundled], worldMap: .empty)
        let model = AppModel(store: try Store(location: .memory), geoIP: library, alertQueue: AlertQueue())
        model.enqueueAlert(PendingAlert(app: T.slack, endpoint: Endpoint(host: nil, ip: "8.8.8.8", port: 443, transport: .udp)))
        #expect(model.pendingAlerts.first?.endpoint.geo != nil)
    }
}
