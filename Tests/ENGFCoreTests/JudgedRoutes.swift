import Foundation
@testable import ENGFCore

extension RoutingTable {
    struct VPNAdmission {
        var request: ConnectionRequest
        var tunnel: VPNTunnel
        var rule: UUID
    }

    static func throughVPN(_ request: ConnectionRequest, socketProtocol: Int32? = nil, in engine: RuleEngine, vpn: VPNRouting?, proxyActive: Bool,
                           now: Date = Date()) -> VPNAdmission? {
        let judged = judge(request, socketProtocol: socketProtocol, in: engine, vpn: vpn, proxyActive: proxyActive, now: now)
        guard let rule = judged.vpnRule, let service = vpn?.services.services.first(where: { $0.interface == judged.request.interface.name }) else { return nil }
        return VPNAdmission(request: judged.request, tunnel: VPNTunnel(serviceID: service.id, interface: judged.request.interface.name), rule: rule)
    }

    static func unguardedKillSwitch(_ request: ConnectionRequest, socketProtocol: Int32? = nil, in engine: RuleEngine, now: Date = Date()) -> UUID? {
        let judged = judge(request, socketProtocol: socketProtocol, in: engine, vpn: nil, proxyActive: false, now: now)
        return judged.isGuarded ? judged.guardRule : nil
    }
}
