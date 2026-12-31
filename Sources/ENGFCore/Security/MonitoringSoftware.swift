import ENGFRust

public struct MonitoringSoftware: Sendable, Hashable {
    public enum Kind: UInt8, Sendable, CaseIterable { case protection, dataLoss, management, access, inventory, activity }

    public let name: String
    public let kind: Kind

    public init(name: String, kind: Kind) { self.name = name; self.kind = kind }

    public init?(_ app: AppIdentity) {
        guard app.signing.kind == .developerID, app.signing.isDevelopment != true, let team = app.signing.teamID else { return nil }
        let signature = RuleWire.written { w in
            w.text(team)
            w.list([app.signing.identifier, app.bundleID, app.containerBundleID].compactMap(\.self)) { $0.text($1) }
        }
        let found = signature.read { data, count in WireReader.filled(room: 64) { engf_monitoring_software(data, count, $0, $1) } }
        guard let kind = found.first.flatMap(Kind.init) else { return nil }
        self.init(name: String(decoding: found.dropFirst(), as: UTF8.self), kind: kind)
    }

    public var summary: String {
        switch kind {
        case .protection: tr("\(name) is endpoint protection. Software of this kind can watch the programs, files and connections of a Mac for attacks. Organizations often install it on their computers.")
        case .dataLoss: tr("\(name) is data loss prevention. Software of this kind can watch files and connections so that the data of an organization does not leave it.")
        case .management: tr("\(name) is device management. With software of this kind an organization can set up a Mac, install programs and change settings.")
        case .access: tr("\(name) is secure access software. Software of this kind can take the connections of a Mac through the network or web filter of an organization.")
        case .inventory: tr("\(name) is inventory software. Software of this kind can report the programs, settings and state of a Mac to whoever manages it.")
        case .activity: tr("\(name) is activity monitoring. Software of this kind can record what is done on a Mac for an organization.")
        }
    }
}
