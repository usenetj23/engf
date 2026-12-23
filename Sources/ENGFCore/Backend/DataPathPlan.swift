import ENGFRust

public enum DataPathPlan {
    public enum Rest: UInt8, Sendable {
        case allow = 0
        case passAndWatch = 1
        case passAndReadAll = 2
        case drop = 3
    }

    public static func rest(lookup: Bool, awaitsProxy: Bool, overdue: Bool) -> Rest {
        Rest(rawValue: engf_datapath_rest(lookup, awaitsProxy, overdue)) ?? .drop
    }
}
