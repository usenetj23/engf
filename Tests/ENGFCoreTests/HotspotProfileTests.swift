import Testing
@testable import ENGFCore

@Suite("Hotspot profiles") struct HotspotProfileTests {
    private func profiles() -> [Profile] {
        var phone = Profile(name: "Phone", sortOrder: 1)
        phone.activatesOnHotspot = true
        return [Profile(name: "Default", isFallback: true, sortOrder: 0), phone]
    }

    @Test func switchesOnAnExpensiveNetworkOnly() {
        #expect(ProfileSwitcher.select(from: profiles(), for: NetworkContext(isExpensive: true))?.name == "Phone")
        #expect(ProfileSwitcher.select(from: profiles(), for: NetworkContext(ssid: "Home"))?.name == "Default")
    }
}
