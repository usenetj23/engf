import Foundation

public enum LocalDiscovery {
    public static let groupID = UUID(uuidString: "D15C0000-0000-4000-8000-000000000001")!
    public static let ruleID = UUID(uuidString: "D15C0000-0001-4000-8000-000000000001")!
    public static let groupName = stored("Local Network Discovery")
    public static let rapportRuleID = UUID(uuidString: "D15C0000-0001-4000-8000-000000000002")!
    public static let airPlayRuleIDs = [UUID(uuidString: "D15C0000-0001-4000-8000-000000000003")!,
                                        UUID(uuidString: "D15C0000-0001-4000-8000-000000000004")!]
    public static let netBIOSRuleIDs = [UUID(uuidString: "D15C0000-0001-4000-8000-000000000005")!,
                                        UUID(uuidString: "D15C0000-0001-4000-8000-000000000006")!]
    public static let netBIOSPorts: [UInt16] = [137, 138]
    public static let mdnsPort: UInt16 = 5353
    public static let airPlayPorts: [UInt16] = [7000, 5000]
    static let rapportPath = "/usr/libexec/rapportd"
    static let netBIOSPath = "/usr/sbin/netbiosd"
    static let airPlayPath = "/System/Library/CoreServices/AirPlay Receiver.app/Contents/MacOS/AirPlay Receiver"

    public static func group(sortOrder: Int) -> RuleGroup {
        RuleGroup(id: groupID, name: groupName, color: .gray, sortOrder: sortOrder)
    }

    public static func rules(createdAt: Date) -> [Rule] {
        let resolver = AppRef(name: "mDNSResponder", path: AppleServices.systemResolverPath, identifyBy: .path)
        let rapport = AppRef(name: "rapportd", path: rapportPath, identifyBy: .path)
        let airPlay = AppRef(name: "AirPlay Receiver", path: airPlayPath, identifyBy: .path)
        let allowed: [(UUID, AppRef, PortMatcher, TransportMatcher)] =
            [(ruleID, resolver, .single(mdnsPort), .udp), (rapportRuleID, rapport, .any, .tcp)]
            + zip(airPlayRuleIDs, airPlayPorts).map { ($0, airPlay, PortMatcher.single($1), TransportMatcher.tcp) }
        let allows = allowed.map { id, app, port, transport in
            var condition = RuleCondition(app: .app(app), server: .network(.localNetwork), port: port, transport: transport,
                                          direction: .incoming)
            condition.verifiedOnly = true
            return Rule(id: id, action: .allow, condition: condition, createdAt: createdAt, groupID: groupID)
        }
        let netBIOS = AppRef(name: "netbiosd", path: netBIOSPath, identifyBy: .path)
        let denies = zip(netBIOSRuleIDs, netBIOSPorts).map { id, port in
            let condition = RuleCondition(app: .app(netBIOS), server: .network(.localNetwork), port: .single(port), transport: .udp,
                                          direction: .incoming)
            return Rule(id: id, action: .deny, condition: condition, createdAt: createdAt, groupID: groupID)
        }
        return allows + denies
    }
}
