import AppKit
import Foundation
import SwiftUI
import Testing
@testable import ENGFCore
@testable import ENGFUI

@MainActor @Suite struct InterfacesViewTests {
    @Test func listsTheInterfacesInTheNetworkTools() {
        #expect(NetworkTool.allCases.contains(.interfaces) && NetworkTool.interfaces.title == "Interfaces")
    }

    @Test func rendersWhenAskedFor() throws {
        guard let dir = ProcessInfo.processInfo.environment["ENGF_SNAPSHOT_DIR"] else { return }
        let interfaces = [
            InterfaceInfo(name: "en14", kind: .ethernet, hardwarePort: "USB 10/100/1G/2.5G/5G LAN", serviceName: "USB 10/100/1G/2.5G/5G LAN",
                          isUp: true, isRunning: true, ipv4: ["192.168.1.16/24"], router: "192.168.1.254", dnsServers: ["10.255.255.1"],
                          macAddress: "00:e0:4c:46:34:91", mtu: 1500, isPrimary: true),
            InterfaceInfo(name: "utun5", kind: .vpn, serviceName: "Home tunnel", vpnType: "com.wireguard.macos",
                          isUp: true, isRunning: true, ipv4: ["10.6.0.2/32"], mtu: 1420),
            InterfaceInfo(name: "en0", kind: .wifi, hardwarePort: "Wi-Fi", serviceName: "Wi-Fi", isUp: true, isRunning: true,
                          ipv4: ["172.20.10.11/28"], router: "172.20.10.1", dnsServers: ["172.20.10.1"], macAddress: "fc:b2:14:90:93:22", mtu: 1500),
            InterfaceInfo(name: "en10", kind: .iPhoneUSB, hardwarePort: "iPhone USB"),
        ]
        let view = InterfacesView(showing: interfaces)
        for (scheme, name) in [(NSAppearance.Name.aqua, "light"), (.darkAqua, "dark")] {
            try SnapshotTests.render(view, size: CGSize(width: 520, height: 760), appearance: scheme,
                                     to: URL(fileURLWithPath: dir).appendingPathComponent("interfaces-\(name).png"))
        }
    }
}
