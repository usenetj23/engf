enum BuiltInNames {
    private static let groups: Set<String> = [
        stored("My Rules"), stored("Blocked Trackers"), stored("Scanners"), stored("LuLu rules"), stored("Managed by Your Organization"),
        ServiceCatalog.groupName, LocalDiscovery.groupName, AppleServices.groupName, LanScanRule.groupName, stored("New Applications"),
    ]
    private static let profile = stored("Default##profile")
    private static let onlyIn = "Only in "

    static func group(_ name: String) -> String { groups.contains(name) || name.hasPrefix(onlyIn) ? shown(name) : name }
    static func profile(_ name: String) -> String { name == profile ? tr("Default##profile") : name }
}

extension RuleGroup {
    public var title: String { BuiltInNames.group(name) }
}

extension Profile {
    public var title: String { BuiltInNames.profile(name) }
}
