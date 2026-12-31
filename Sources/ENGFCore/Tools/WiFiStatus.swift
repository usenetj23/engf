import Foundation
import CoreWLAN

public struct WiFiStatus: Sendable, Equatable {
    public enum Band: Sendable, Equatable {
        case ghz2, ghz5, ghz6, unknown

        public var title: String {
            switch self {
            case .ghz2: "2.4 GHz"
            case .ghz5: "5 GHz"
            case .ghz6: "6 GHz"
            case .unknown: tr("Unknown")
            }
        }
    }

    public enum Quality: Sendable, Equatable {
        case excellent, good, fair, poor

        public var title: String {
            switch self {
            case .excellent: tr("Excellent##quality")
            case .good: tr("Good##quality")
            case .fair: tr("Fair##quality")
            case .poor: tr("Poor##quality")
            }
        }
    }

    public var interfaceName: String?
    public var isPoweredOn: Bool
    public var ssid: String?
    public var isConnected: Bool
    public var rssi: Int
    public var noise: Int
    public var channel: Int
    public var band: Band
    public var channelWidth: Int?
    public var transmitRate: Double
    public var phyMode: String
    public var security: String

    public init(interfaceName: String?, isPoweredOn: Bool, ssid: String?, isConnected: Bool, rssi: Int, noise: Int, channel: Int,
                band: Band, channelWidth: Int?, transmitRate: Double, phyMode: String, security: String) {
        self.interfaceName = interfaceName
        self.isPoweredOn = isPoweredOn
        self.ssid = ssid
        self.isConnected = isConnected
        self.rssi = rssi
        self.noise = noise
        self.channel = channel
        self.band = band
        self.channelWidth = channelWidth
        self.transmitRate = transmitRate
        self.phyMode = phyMode
        self.security = security
    }

    public var snr: Int? { noise == 0 ? nil : rssi - noise }

    public var quality: Quality? {
        guard isConnected, rssi != 0 else { return nil }
        if let snr {
            return snr >= 40 ? .excellent : snr >= 25 ? .good : snr >= 15 ? .fair : .poor
        }
        return rssi >= -55 ? .excellent : rssi >= -67 ? .good : rssi >= -75 ? .fair : .poor
    }

    public static func current() -> WiFiStatus? {
        guard let interface = CWWiFiClient.shared().interface() else { return nil }
        let channel = interface.wlanChannel()
        let connected = channel != nil && interface.rssiValue() != 0
        return WiFiStatus(
            interfaceName: interface.interfaceName,
            isPoweredOn: interface.powerOn(),
            ssid: interface.ssid(),
            isConnected: connected,
            rssi: interface.rssiValue(),
            noise: interface.noiseMeasurement(),
            channel: channel?.channelNumber ?? 0,
            band: Self.band(channel?.channelBand),
            channelWidth: Self.width(channel?.channelWidth),
            transmitRate: interface.transmitRate(),
            phyMode: Self.phyName(interface.activePHYMode()),
            security: Self.securityName(interface.security()))
    }

    private static func band(_ band: CWChannelBand?) -> Band {
        switch band {
        case .band2GHz?: .ghz2
        case .band5GHz?: .ghz5
        case .band6GHz?: .ghz6
        default: .unknown
        }
    }

    private static func width(_ width: CWChannelWidth?) -> Int? {
        switch width {
        case .width20MHz?: 20
        case .width40MHz?: 40
        case .width80MHz?: 80
        case .width160MHz?: 160
        default: nil
        }
    }

    private static func phyName(_ mode: CWPHYMode) -> String {
        switch mode {
        case .modeNone: tr("None")
        case .mode11a: "802.11a"
        case .mode11b: "802.11b"
        case .mode11g: "802.11g"
        case .mode11n: "802.11n (Wi-Fi 4)"
        case .mode11ac: "802.11ac (Wi-Fi 5)"
        case .mode11ax: "802.11ax (Wi-Fi 6)"
        case .mode11be: "802.11be (Wi-Fi 7)"
        @unknown default: tr("Unknown")
        }
    }

    private static func securityName(_ security: CWSecurity) -> String {
        switch security {
        case .none: tr("Open##network")
        case .WEP: "WEP"
        case .dynamicWEP: tr("Dynamic WEP")
        case .wpaPersonal: tr("WPA Personal")
        case .wpaPersonalMixed: tr("WPA/WPA2 Personal")
        case .wpa2Personal: tr("WPA2 Personal")
        case .personal: tr("Personal")
        case .wpa3Personal: tr("WPA3 Personal")
        case .wpa3Transition: tr("WPA2/WPA3 Personal")
        case .wpaEnterprise: tr("WPA Enterprise")
        case .wpaEnterpriseMixed: tr("WPA/WPA2 Enterprise")
        case .wpa2Enterprise: tr("WPA2 Enterprise")
        case .enterprise: tr("Enterprise")
        case .wpa3Enterprise: tr("WPA3 Enterprise")
        case .OWE: tr("Enhanced Open (OWE)")
        case .oweTransition: tr("Enhanced Open (transition)")
        case .unknown: tr("Unknown")
        @unknown default: tr("Unknown")
        }
    }
}
