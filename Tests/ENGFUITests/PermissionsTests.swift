import Foundation
import Testing
import UserNotifications
@testable import ENGFUI

@MainActor
@Suite("System permissions") struct PermissionsTests {
    @Test(arguments: [
        (UNAuthorizationStatus.notDetermined, NotificationAccess.notDetermined),
        (.denied, .denied),
        (.authorized, .allowed),
        (.provisional, .allowed),
    ])
    func notificationStatusIsReadAsAccess(status: UNAuthorizationStatus, expected: NotificationAccess) {
        #expect(NotificationAccess.from(status) == expected)
    }

    @Test func everySettingsPaneHasAnAddressTheSystemUnderstands() {
        for pane in SystemSettingsPane.allCases {
            let url = pane.url
            #expect(url.scheme == "x-apple.systempreferences")
            #expect(url.absoluteString.count > "x-apple.systempreferences:".count)
        }
        #expect(Set(SystemSettingsPane.allCases.map(\.url)).count == SystemSettingsPane.allCases.count)
    }
}
