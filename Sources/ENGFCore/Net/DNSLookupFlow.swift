import Foundation

public enum DNSLookupFlow {
    public static func isLookup(udp: Bool, port: UInt16, direction: TrafficDirection) -> Bool {
        udp && port == 53 && direction == .outgoing
    }

    public static func judgedName(_ claimed: String?, isLookup: Bool, proxyAnswers: (String) -> Bool) -> String? {
        guard isLookup, let claimed, proxyAnswers(claimed) else { return claimed }
        return nil
    }
}
