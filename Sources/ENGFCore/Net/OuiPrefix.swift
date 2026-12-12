import Foundation
import os


public enum OuiPrefix {
    static let table: [String: String] = [
    "A4C138": "Apple", "F0DCE2": "Apple", "3C0754": "Apple", "8C8590": "Apple", "ACBC32": "Apple", "F82793": "Apple",
    "8CCE4E": "Samsung", "A0CBFD": "Samsung", "5425EA": "Samsung", "D87D76": "Samsung", "000C29": "Cisco",
    "001A2F": "Cisco", "1C1B0D": "Cisco", "44D9E7": "Cisco", "20E52A": "Netgear", "A021B7": "Netgear",
    "C03F0E": "Netgear", "50C7BF": "TP-Link", "B0487A": "TP-Link", "E894F6": "TP-Link", "F4F26D": "TP-Link",
    "10BF48": "ASUS", "107B44": "ASUS", "2C4D54": "ASUS", "B827EB": "Raspberry Pi", "DC8E95": "Raspberry Pi",
    "E45F01": "Raspberry Pi", "8086F2": "Intel", "A4C3F0": "Intel", "58A023": "Intel", "00E04C": "Realtek",
    "70FC8F": "Freebox", "001D19": "Freebox", "F4CAE5": "Freebox", "14A9E3": "Orange", "A09169": "Orange",
    "449F51": "Bouygues", "EC43E6": "SFR", "2485B5": "SFR", "54600A": "Google", "F88FCA": "Google",
    "A47733": "Google", "A002DC": "Amazon", "FC65DE": "Amazon", "B47C9C": "Amazon", "5CAAFD": "Sonos",
    "B8E937": "Sonos", "7C1E52": "Microsoft", "28184D": "Microsoft", "00D9D1": "Sony", "F8D0AC": "Sony",
    "000393": "Apple", "000502": "Apple", "000A27": "Apple", "000A95": "Apple", "000D93": "Apple", "0010FA": "Apple", "001124": "Apple", "001451": "Apple", "0016CB": "Apple", "0017F2": "Apple",
    "001A11": "Google", "00F620": "Google", "04006E": "Google", "04C8B0": "Google", "088BC8": "Google", "089E08": "Google",
    "0000F0": "Samsung", "0007AB": "Samsung", "001247": "Samsung", "0012FB": "Samsung", "001377": "Samsung", "001599": "Samsung",
    "000278": "Samsung", "0015B9": "Samsung",
    "009EC8": "Xiaomi", "00C30A": "Xiaomi", "00EC0A": "Xiaomi", "04106B": "Xiaomi", "04B167": "Xiaomi", "04C807": "Xiaomi",
    "0002B3": "Intel", "000347": "Intel", "000423": "Intel", "0007E9": "Intel", "000CF1": "Intel", "000E0C": "Intel",
    "002522": "ASRock", "54FB66": "ASRock", "7085C2": "ASRock", "9C6B00": "ASRock",
    "FC934E": "Realtek",
    "004B12": "Espressif", "007007": "Espressif", "00FB4A": "Espressif", "048308": "Espressif", "04B247": "Espressif",
    "00337A": "Tuya", "105A17": "Tuya", "10D561": "Tuya",
    "007147": "Amazon", "008621": "Amazon", "00BB3A": "Amazon", "00F361": "Amazon",
    "0003FF": "Microsoft", "000D3A": "Microsoft", "00125A": "Microsoft", "00155D": "Microsoft", "0017FA": "Microsoft",
    "0009BF": "Nintendo", "001656": "Nintendo", "0017AB": "Nintendo", "00191D": "Nintendo",
    "000E58": "Sonos", "347E5C": "Sonos", "38420B": "Sonos",
    "001F20": "Logitech", "0881B2": "Logitech", "109497": "Logitech", "34885D": "Logitech",
    "000AEB": "TP-Link", "001478": "TP-Link", "0019E0": "TP-Link", "001D0F": "TP-Link", "002127": "TP-Link", "0023CD": "TP-Link",
    "00156D": "Ubiquiti", "002722": "Ubiquiti", "0418D6": "Ubiquiti", "0CEA14": "Ubiquiti",
    "00095B": "Netgear", "000FB5": "Netgear", "00146C": "Netgear", "00184D": "Netgear", "001B2F": "Netgear",
    "000C6E": "ASUS", "000EA6": "ASUS", "00112F": "ASUS", "0011D8": "ASUS", "0013D4": "ASUS",
    "00065B": "Dell", "000874": "Dell", "000BDB": "Dell", "000097": "Dell",
    "000B86": "HPE", "001438": "HPE",
    "10C595": "Lenovo", "809621": "Lenovo", "A41194": "Lenovo",
    "001882": "Huawei", "001E10": "Huawei", "002568": "Huawei", "00259E": "Huawei", "002EC7": "Huawei", "0034FE": "Huawei",
    "00000C": "Cisco", "000142": "Cisco", "000143": "Cisco", "000163": "Cisco", "000164": "Cisco", "000196": "Cisco",
    "28CDC1": "Raspberry Pi", "2CCF67": "Raspberry Pi", "88A29E": "Raspberry Pi", "98FE54": "Raspberry Pi",
    "A8610A": "Arduino",
    "00054E": "Philips", "E8C1D7": "Philips", "00095C": "Philips",
    "18C23C": "Aqara (Lumi United)", "54EF44": "Aqara (Lumi United)",
    "8400EC": "Shelly",
    "54D272": "Nuki",
    "4CC206": "Somfy",
    "00014A": "Sony", "000AD9": "Sony", "000E07": "Sony", "000FDE": "Sony", "00041F": "Sony",
    "001C62": "LG", "001E75": "LG", "001F6B": "LG", "001FE3": "LG",
    "001267": "Panasonic",
    "000C41": "Linksys", "000E08": "Linksys", "00045A": "Linksys",
    "00173F": "Belkin", "001CDF": "Belkin", "002275": "Belkin",
    "00055D": "D-Link", "0080C8": "D-Link",
    "00040E": "AVM (Fritz!Box)", "00150C": "AVM (Fritz!Box)", "001A4F": "AVM (Fritz!Box)",
    "001349": "Zyxel", "0019CB": "Zyxel", "0023F8": "Zyxel",
    "0014D1": "TRENDnet", "3C8CF8": "TRENDnet",
    "446132": "ecobee",
    "18B430": "Nest Labs", "641666": "Nest Labs",
    "08BA5F": "Hisense", "08D0B7": "Hisense",
    "00047D": "Motorola", "001885": "Motorola", "001F92": "Motorola",
    "00152A": "Nokia", "00192D": "Nokia", "00BD3A": "Nokia",
    "00054F": "Garmin", "0C7E24": "Garmin",
    "1800DB": "Fitbit", "58A87B": "Fitbit",
    "0024E4": "Withings",
    "789C85": "August",
    "001E1E": "Honeywell",
    "2CAA8E": "Wyze", "7C78B2": "Wyze",
    "000FE7": "Lutron",
    "C42996": "Signify (Philips Hue)", "FC268C": "Signify (Philips Hue)",
    "000C8A": "Bose", "0452C7": "Bose",
    "000D4B": "Roku", "080581": "Roku", "105932": "Roku",
    "009CC0": "vivo", "041FB8": "vivo", "0823B2": "vivo",
    "2CA7EF": "OnePlus", "30BB7D": "OnePlus",
    "00CAE0": "OPPO", "042405": "OPPO", "04DBD9": "OPPO",
    "00A307": "Honor", "047975": "Honor", "0884FB": "Honor",
    "00A0C6": "Qualcomm", "649C81": "Qualcomm", "88124E": "Qualcomm",
    "000AF7": "Broadcom", "000DB6": "Broadcom",
    "000A00": "MediaTek", "000C43": "MediaTek",
    "34800D": "Marvell", "5027E4": "Marvell",
    "0004A3": "Microchip", "001EC0": "Microchip",
    "007230": "Nordic Semiconductor", "F4CE36": "Nordic Semiconductor",
    "001237": "Texas Instruments", "00124B": "Texas Instruments", "0012D1": "Texas Instruments",
    "00A050": "Cypress",
    "000B57": "Silicon Laboratories", "003C84": "Silicon Laboratories", "00BE44": "Silicon Laboratories",
    "E0319E": "Valve",
    "480560": "Meta", "509903": "Meta", "78C4FA": "Meta", "4857DD": "Meta",
    "30E3D6": "Spotify",
    "0C298F": "Tesla", "4CFCAA": "Tesla",
    "044169": "GoPro", "045747": "GoPro",
    "3491F0": "DJI", "9C5A8A": "DJI",
    "000474": "Legrand",
    "000054": "Schneider Electric", "00006C": "Schneider Electric",
    "2C301A": "Technicolor",
    "0000C5": "CommScope", "0000CA": "CommScope",
    "000585": "Juniper", "0010DB": "Juniper",
    "00090F": "Fortinet", "000CE6": "Fortinet",
    "001B17": "Palo Alto", "00869C": "Palo Alto",
    "00175C": "Sharp", "001CEE": "Sharp",
    "000039": "Toshiba", "E83A97": "Toshiba",
    "000378": "Humax",
    "188219": "Alibaba Cloud", "D896E0": "Alibaba Cloud",
    "68EC8A": "IKEA",
    "841826": "Osram",
    "70EE50": "Netatmo",
    "188ED5": "TP Vision (Philips TV)", "70AF24": "TP Vision (Philips TV)",
    "0007CB": "Freebox"
    ]

    public static var entryCount: Int { table.count }

    public static func canonicalMAC(_ mac: String) -> String? {
        var text = mac.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("0x") { text = String(text.dropFirst(2)) }
        let separator: Character = text.contains("-") ? "-" : ":"
        let body = text.replacingOccurrences(of: (separator == "-" ? ":" : "-"), with: String(separator))
        var octets = body.split(separator: separator, omittingEmptySubsequences: false)
        if octets.count == 1, octets[0].count == 12, octets[0].allSatisfy(\.isHexDigit) {
            let flat = octets[0]
            octets = stride(from: 0, to: 12, by: 2).map { offset in
                let start = flat.index(flat.startIndex, offsetBy: offset)
                return flat[start..<flat.index(start, offsetBy: 2)]
            }
        }
        guard octets.count == 6, octets.allSatisfy({ (1...2).contains($0.count) && $0.allSatisfy(\.isHexDigit) }) else { return nil }
        return octets.map { octet in octet.count == 1 ? "0\(octet.uppercased())" : octet.uppercased() }
            .joined(separator: ":")
    }

    public static func prefix(ofMAC mac: String) -> String? {
        guard let canonical = canonicalMAC(mac) else { return nil }
        return String(canonical.prefix(8).replacingOccurrences(of: ":", with: ""))
    }

    public static func vendor(forMAC mac: String) -> String? {
        guard let canonical = canonicalMAC(mac), let short = prefix(ofMAC: canonical) else { return nil }
        if let name = table[short] { return name }
        let digits = canonical.filter(\.isHexDigit)
        let full = registry.withLock { $0 }
        return [9, 7, 6].lazy.compactMap { full[String(digits.prefix($0))] }.first
    }

    private static let registry = OSAllocatedUnfairLock<[String: String]>(initialState: [:])

    public static func useRegistry(_ text: String) {
        var full: [String: String] = [:]
        for line in text.split(separator: "\n") {
            let parts = line.split(separator: "\t", maxSplits: 1)
            if parts.count == 2 { full[String(parts[0])] = String(parts[1]) }
        }
        let loaded = full
        registry.withLock { $0 = loaded }
    }

    public static func isLocallyAdministered(_ mac: String) -> Bool {
        guard let canonical = canonicalMAC(mac) else { return false }
        guard let first = UInt8(canonical.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }
}
