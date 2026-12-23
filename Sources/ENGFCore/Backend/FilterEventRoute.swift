import Foundation

extension FilterIPC.Event {
    public enum Route: Sendable {
        case connection(ConnectionEvent)
        case sample
        case alert(PendingAlert)
    }

    public var route: Route {
        switch self {
        case .opened(let connection): .connection(.opened(connection))
        case .traffic(let id, let sent, let received, let at): .connection(.traffic(id: id, bytesSent: sent, bytesReceived: received, at: at))
        case .closed(let id, let at): .connection(.closed(id: id, at: at))
        case .sample, .appSample: .sample
        case .alert(let alert): .alert(alert)
        case .alertClosed(let id): .connection(.alertWithdrawn(id: id))
        case .dnsCommand(let answer): .connection(.dnsCommand(answer))
        case .inspected(let report): .connection(.inspected(report))
        case .routed(let id, let outcome): .connection(.routed(id: id, outcome: outcome))
        case .configurationFault(let fault): .connection(.configurationFault(fault))
        case .configurationReverted(let notice): .connection(.configurationReverted(notice))
        case .suspect(let found): .connection(.suspect(found))
        }
    }
}
