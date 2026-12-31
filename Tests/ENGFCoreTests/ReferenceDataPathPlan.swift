enum ReferenceDataPathPlan: Int {
    case allow = 0, passAndWatch, passAndReadAll, drop

    static func rest(lookup: Bool, awaitsProxy: Bool, overdue: Bool) -> Self {
        if overdue { return .drop }
        return lookup ? .passAndReadAll : awaitsProxy ? .passAndWatch : .allow
    }
}
