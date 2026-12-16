import Foundation

public struct AttackTechnique: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var name: String
    public var tactics: [String]

    public init(id: String, name: String, tactics: [String]) {
        self.id = id; self.name = name; self.tactics = tactics
    }

    public var label: String { "\(id) \(name)" }

    public var parentID: String? { id.firstIndex(of: ".").map { String(id[..<$0]) } }

    public var url: URL? { URL(string: "https://attack.mitre.org/techniques/\(id.replacingOccurrences(of: ".", with: "/"))/") }

    public var subtechniqueName: String {
        guard parentID != nil, let colon = name.firstIndex(of: ":") else { return name }
        return String(name[name.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
    }

    public static func isValidID(_ text: String) -> Bool {
        text.wholeMatch(of: #/T\d{4}(\.\d{3})?/#) != nil
    }


    public static let applicationLayerProtocol = AttackTechnique(id: "T1071", name: "Application Layer Protocol", tactics: ["Command and Control"])
    public static let dnsProtocol = AttackTechnique(id: "T1071.004", name: "Application Layer Protocol: DNS", tactics: ["Command and Control"])
    public static let domainGenerationAlgorithms = AttackTechnique(id: "T1568.002", name: "Dynamic Resolution: Domain Generation Algorithms", tactics: ["Command and Control"])
    public static let protocolTunneling = AttackTechnique(id: "T1572", name: "Protocol Tunneling", tactics: ["Command and Control"])
    public static let nonStandardPort = AttackTechnique(id: "T1571", name: "Non-Standard Port", tactics: ["Command and Control"])
    public static let networkServiceDiscovery = AttackTechnique(id: "T1046", name: "Network Service Discovery", tactics: ["Discovery"])
    public static let bruteForce = AttackTechnique(id: "T1110", name: "Brute Force", tactics: ["Credential Access"])
    public static let arpCachePoisoning = AttackTechnique(id: "T1557.002", name: "Adversary-in-the-Middle: ARP Cache Poisoning", tactics: ["Credential Access", "Collection"])
    public static let impairDefenses = AttackTechnique(id: "T1562.001", name: "Impair Defenses: Disable or Modify Tools", tactics: ["Defense Evasion"])
    public static let evilTwin = AttackTechnique(id: "T1557.004", name: "Adversary-in-the-Middle: Evil Twin", tactics: ["Credential Access", "Collection"])
}

extension SecurityAlertKind {
    public var attackTechniques: [AttackTechnique] {
        switch self {
        case .dnsTunnel: [.dnsProtocol, .protocolTunneling]
        case .dnsCommand: [.dnsProtocol]
        case .dga: [.domainGenerationAlgorithms]
        case .beacon: [.applicationLayerProtocol]
        case .suspiciousPort, .protocolMismatch: [.nonStandardPort]
        case .portScan, .honeyPortProbe, .outboundScan: [.networkServiceDiscovery]
        case .bruteForce: [.bruteForce]
        case .arpSpoof: [.arpCachePoisoning]
        case .wifiTwin: [.evilTwin]
        case .selfIntegrity, .changedWhileClosed: [.impairDefenses]
        case .newHost, .uploadSpike, .cleartext, .watchlistHit, .threatHit, .repeatedBlock, .mlAnomaly, .killchain,
             .flowDrift, .dualUse, .shadowAI, .aiSpike, .unattendedEgress, .custom, .connectionBurst,
             .exfiltrationBurst, .volumeDeviation, .canaryTampered, .directDNS, .appDoH, .dnsLookupVolume, .idsMatch, .weakTls, .dataUse, .connectionRate, .mcpServer, .sinkholedName: []
        }
    }
}
