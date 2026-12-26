import Foundation
import Network

public enum RelayParameters {
    public enum Problem: Error, Equatable, Sendable {
        case interfaceMissing
        case unusableTarget
    }

    public static func make(_ spec: RelaySpec, transport: TransportProtocol, interface: NWInterface?) -> Result<NWParameters, Problem> {
        let isTCP = transport == .tcp
        let parameters: NWParameters
        if isTCP {
            let tcp = NWProtocolTCP.Options()
            tcp.noDelay = true
            parameters = NWParameters(tls: nil, tcp: tcp)
        } else {
            parameters = NWParameters(dtls: nil, udp: NWProtocolUDP.Options())
        }
        if let serviceClass = spec.serviceClass { parameters.serviceClass = serviceClass.networkClass }
        switch spec.target {
        case nil, .endpoint?:
            break
        case .interface(let name)?:
            guard let interface, interface.name == name else { return .failure(.interfaceMissing) }
            parameters.requiredInterface = interface
        case .socks5(let host, let port)?:
            guard isTCP, let endpoint = endpoint(host, port) else { return .failure(.unusableTarget) }
            parameters.setPrivacyContext(context(ProxyConfiguration(socksv5Proxy: endpoint)))
        case .httpConnect(let host, let port)?:
            guard isTCP, let endpoint = endpoint(host, port) else { return .failure(.unusableTarget) }
            parameters.setPrivacyContext(context(ProxyConfiguration(httpCONNECTProxy: endpoint)))
        case .profileNetwork?, .vpn?:
            return .failure(.interfaceMissing)
        case .unsupported?:
            return .failure(.unusableTarget)
        }
        return .success(parameters)
    }

    private static func endpoint(_ host: String, _ port: UInt16) -> NWEndpoint? {
        guard port != 0, let nwPort = NWEndpoint.Port(rawValue: port) else { return nil }
        return .hostPort(host: NWEndpoint.Host(host), port: nwPort)
    }

    private static func context(_ proxy: ProxyConfiguration) -> NWParameters.PrivacyContext {
        var proxy = proxy
        proxy.allowFailover = false
        let context = NWParameters.PrivacyContext(description: "eNGF route")
        context.proxyConfigurations = [proxy]
        return context
    }
}

extension ServiceClass {
    public var networkClass: NWParameters.ServiceClass {
        switch self {
        case .background: .background
        case .bestEffort: .bestEffort
        case .interactiveVideo: .interactiveVideo
        case .interactiveVoice: .interactiveVoice
        case .responsiveData: .responsiveData
        case .signaling: .signaling
        }
    }
}

public enum RouteFailure {
    public static func isDefiniteRefusal(target: RouteTarget?, posixCode: Int32) -> Bool {
        switch target {
        case .socks5?, .httpConnect?, .endpoint?: posixCode == ECONNREFUSED
        case .interface?, .profileNetwork?, .vpn?, .unsupported?, nil: false
        }
    }
}
