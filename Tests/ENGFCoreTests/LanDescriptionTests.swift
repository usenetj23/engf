import Foundation
import Testing
@testable import ENGFCore

@Suite("LAN descriptions") struct LanDescriptionTests {
    static func record(_ strings: [String]) -> [UInt8] { strings.flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } }

    @Test func readsAnAppleDeviceFromItsAirPlayRecord() {
        let txt = LanDescription.txtRecord(Self.record(["model=AppleTV6,2", "osvers=18.2", "flag"]))
        #expect(LanDescription.bonjour(serviceType: "_airplay._tcp.", txt: txt)
            == LanDescription(vendor: "Apple", kind: "Apple TV", model: "AppleTV6,2", os: "tvOS 18.2"))
    }

    @Test func readsAPrinterAndIgnoresADamagedRecord() {
        let printer = LanDescription.bonjour(serviceType: "_ipp._tcp", txt: ["ty": "Brother DCP-T435W", "usb_mfg": "Brother"])
        #expect(printer == LanDescription(vendor: "Brother", kind: "Printer", model: "Brother DCP-T435W"))
        #expect(LanDescription.txtRecord([200, 1, 2]).isEmpty)
    }

    @Test func textFromTheNetworkIsOneShortPrintableLine() {
        #expect(LanDescription.clean("a\u{0}b\nc") == "abc")
        #expect(LanDescription.clean(String(repeating: "x", count: 500))?.count == LanDescription.maximumLength)
        #expect(LanDescription.clean("  ") == nil)
    }

    @Test func theRegistryNamesTheNarrowestBlock() {
        OuiPrefix.useRegistry("FCFCFC\tWide\nFCFCFC1\tMiddle\nFCFCFC123\tNarrow\n")
        #expect(OuiPrefix.vendor(forMAC: "FC:FC:FC:12:34:56") == "Narrow")
        #expect(OuiPrefix.vendor(forMAC: "FC:FC:FC:19:00:00") == "Middle")
        #expect(OuiPrefix.vendor(forMAC: "FC:FC:FC:99:00:00") == "Wide")
    }
}

@Suite("LAN scan") struct LanScanTests {
    @Test func unansweredRequestsInTheTableAreNotDevices() {
        let table = [Neighbour(ip: "10.0.0.7", mac: nil, interface: "en0", isPermanent: false),
                     Neighbour(ip: "10.0.0.8", mac: "3C:84:6A:01:02:03", interface: "en0", isPermanent: false)]
        #expect(NeighbourTable.devices(from: table).map(\.ip) == ["10.0.0.8"])
    }

    @Test func onlySmallPrivateSubnetsAreScanned() throws {
        let networks = LanNetwork.build(objects: [], subnets: [try #require(CIDR("10.0.0.0/30")), try #require(CIDR("172.16.0.0/16")),
                                                              try #require(CIDR("8.8.8.0/30"))])
        let targets = LanScanner.targets(in: networks)
        #expect(targets.hosts == ["10.0.0.1", "10.0.0.2"])
        #expect(targets.skipped.count == 1)
    }
}

@Suite("LAN ping") struct LanPingTests {
    @Test func onlyAnEchoReplyCounts() {
        let header: [UInt8] = [0x45] + [UInt8](repeating: 0, count: 19)
        #expect(LanProbes.isEchoReply(header + [0, 0, 0, 0, 0, 0, 0, 1]))
        #expect(!LanProbes.isEchoReply(header + [3, 1, 0, 0, 0, 0, 0, 0]))
        #expect(!LanProbes.isEchoReply([]))
    }
}
