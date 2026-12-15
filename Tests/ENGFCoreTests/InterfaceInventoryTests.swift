import Testing
@testable import ENGFCore

@Suite struct InterfaceInventoryTests {
    typealias Raw = InterfaceInventory.RawInterface
    typealias Service = InterfaceInventory.Service

    let hardware: [String: InterfaceInventory.Hardware] = [
        "en14": .init(port: "USB 10/100/1G/2.5G/5G LAN", type: "Ethernet"),
        "en0": .init(port: "Wi-Fi", type: "IEEE80211"),
        "en10": .init(port: "iPhone USB", type: "Ethernet"),
        "bridge0": .init(port: "Thunderbolt Bridge", type: "Bridge"),
    ]

    func built(_ raw: [Raw], services: [Service] = [], primary: String? = "en14") -> [InterfaceInfo] {
        InterfaceInventory.build(raw: raw, hardware: hardware, services: services, primary: primary)
    }

    @Test func eachInterfaceIsNamedByItsHardwarePortOrKind() {
        let list = built([
            Raw(name: "en14", isUp: true, isRunning: true, ipv4: ["192.168.1.16/24"]),
            Raw(name: "en0", isUp: true, isRunning: true, ipv4: ["172.20.10.11/28"]),
            Raw(name: "en10", isUp: false, isRunning: false),
            Raw(name: "bridge0", isUp: true, isRunning: false),
            Raw(name: "awdl0", isUp: true, isRunning: true),
            Raw(name: "lo0", isUp: true, isRunning: true, isLoopback: true, ipv4: ["127.0.0.1/8"]),
        ])
        let byName = Dictionary(uniqueKeysWithValues: list.map { ($0.name, $0) })
        #expect(byName["en14"]?.kind == .ethernet && byName["en14"]?.title == "USB 10/100/1G/2.5G/5G LAN")
        #expect(byName["en0"]?.kind == .wifi && byName["en0"]?.title == "Wi-Fi")
        #expect(byName["en10"]?.kind == .iPhoneUSB)
        #expect(byName["bridge0"]?.kind == .thunderboltBridge)
        #expect(byName["awdl0"]?.kind == .awdl && byName["lo0"]?.kind == .loopback)
    }

    @Test func activeInterfacesComeFirstWithTheDefaultRouteOnTop() {
        let list = built([
            Raw(name: "en0", isUp: true, isRunning: true, ipv4: ["172.20.10.11/28"]),
            Raw(name: "en10", isUp: false, isRunning: false),
            Raw(name: "en14", isUp: true, isRunning: true, ipv4: ["192.168.1.16/24"]),
        ])
        #expect(list.map(\.name) == ["en14", "en0", "en10"])
        #expect(list[0].isPrimary && !list[1].isPrimary)
        #expect(list[0].isActive && list[1].isActive && !list[2].isActive)
    }

    @Test func anUpInterfaceWithoutAnAddressIsNotActive() {
        let list = built([Raw(name: "en0", isUp: true, isRunning: true)])
        #expect(list.first?.isActive == false)
    }

    @Test func routerAndDNSComeFromTheService() {
        let list = built([Raw(name: "en0", isUp: true, isRunning: true, ipv4: ["172.20.10.11/28"])],
                         services: [Service(interfaceName: "en0", name: "Wi-Fi", type: "IEEE80211", router: "172.20.10.1", dnsServers: ["172.20.10.1"])])
        #expect(list.first?.router == "172.20.10.1" && list.first?.dnsServers == ["172.20.10.1"])
        #expect(list.first?.vpnType == nil)
    }

    @Test func aVPNIsNamedByItsServiceAndHowItIsMade() {
        let list = built([
            Raw(name: "ppp0", isUp: true, isRunning: true, isPointToPoint: true, ipv4: ["10.8.0.2/32"]),
            Raw(name: "utun5", isUp: true, isRunning: true, isPointToPoint: true, ipv4: ["10.6.0.2/32"]),
            Raw(name: "ipsec0", isUp: true, isRunning: true, ipv4: ["10.9.0.2/32"]),
            Raw(name: "utun4", isUp: true, isRunning: true, isPointToPoint: true),
        ], services: [
            Service(interfaceName: "ppp0", name: "VPN Office", type: "PPP", subType: "L2TP"),
            Service(interfaceName: "utun5", name: "Home tunnel", type: "VPN", subType: "com.wireguard.macos"),
            Service(interfaceName: "ipsec0", name: "Branch", type: "IKEv2"),
        ])
        let byName = Dictionary(uniqueKeysWithValues: list.map { ($0.name, $0) })
        #expect(byName["ppp0"]?.kind == .vpn && byName["ppp0"]?.title == "VPN Office" && byName["ppp0"]?.vpnTitle == "L2TP")
        #expect(byName["utun5"]?.kind == .vpn && byName["utun5"]?.vpnTitle == "WireGuard")
        #expect(byName["ipsec0"]?.kind == .vpn && byName["ipsec0"]?.vpnTitle == "IKEv2")
        #expect(byName["utun4"]?.kind == .tunnel && byName["utun4"]?.vpnTitle == nil && byName["utun4"]?.title == "Tunnel")
    }

    @Test func anUnknownVPNAppShowsItsBundleIdentifier() {
        let list = built([Raw(name: "utun6", isUp: true, isRunning: true, ipv4: ["100.64.0.2/32"])],
                         services: [Service(interfaceName: "utun6", name: "Corp", type: "VPN", subType: "com.example.vpn")])
        #expect(list.first?.vpnTitle == "com.example.vpn")
    }

    @Test func theHardwareAddressComesFromTheHardwareAndAPrivateOneIsShownBeside() {
        var hw = hardware
        hw["en0"] = .init(port: "Wi-Fi", type: "IEEE80211", macAddress: "fc:b2:14:90:93:22")
        hw["en14"] = .init(port: "USB LAN", type: "Ethernet", macAddress: "00:e0:4c:46:34:91")
        let list = InterfaceInventory.build(raw: [
            Raw(name: "en0", isUp: true, isRunning: true, ipv4: ["172.20.10.11/28"], macAddress: "d6:e7:3e:8b:9c:1b"),
            Raw(name: "en14", isUp: true, isRunning: true, ipv4: ["192.168.1.16/24"], macAddress: nil),
        ], hardware: hw, services: [], primary: nil)
        let byName = Dictionary(uniqueKeysWithValues: list.map { ($0.name, $0) })
        #expect(byName["en0"]?.macAddress == "fc:b2:14:90:93:22" && byName["en0"]?.addressInUse == "d6:e7:3e:8b:9c:1b")
        #expect(byName["en14"]?.macAddress == "00:e0:4c:46:34:91" && byName["en14"]?.addressInUse == nil)
    }

    @Test func noInterfaceShowsTheMaskedAddress() {
        #expect(!InterfaceInventory.read().contains { $0.macAddress == InterfaceInventory.maskedAddress || $0.addressInUse == InterfaceInventory.maskedAddress })
    }

    @Test func aVPNMadeByMacOSIsNamedByItsProtocol() {
        let list = built([Raw(name: "utun7", isUp: true, isRunning: true, ipv4: ["10.1.0.2/32"])],
                         services: [Service(interfaceName: "utun7", name: "Office", type: "VPN", subType: "com.apple.neplugin.IKEv2")])
        #expect(list.first?.vpnTitle == "IKEv2")
    }

    @Test func readingThisMacGivesNamedInterfaces() {
        let list = InterfaceInventory.read()
        #expect(list.contains { $0.kind == .loopback })
        #expect(Set(list.map(\.name)).count == list.count)
    }
}
