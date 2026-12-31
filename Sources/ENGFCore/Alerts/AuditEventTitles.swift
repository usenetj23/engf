enum AuditEventTitles {
    static let all = [
        stored("Analyzed"), stored("Auto-block added"), stored("Blocklist DNS answer"), stored("Blocklist machine"),
        stored("Blocklist removed"), stored("Blocklist scope"), stored("Blocklist status"), stored("Capture failed"),
        stored("Capture results not saved"), stored("Capture##event"), stored("Changed while closed"), stored("Configuration at launch"),
        stored("Configuration recorded"), stored("Configuration change"), stored("Exit country"), stored("Files encrypted"),
        stored("Managed settings refused"), stored("Packet capture"), stored("Profile applied"), stored("Profile blocklist"),
        stored("Program"), stored("Rate limit block"), stored("Risky change"), stored("Route switch"),
        stored("Rule group subscribed"), stored("Rule group unsubscribed"), stored("Rule group updated"), stored("Rule added"),
        stored("Rule changed"), stored("Rule removed"), stored("Self check"), stored("Shortcut"),
        stored("Tripwire settle"), stored("Widget"), stored("Lockdown on"), stored("Lockdown off"),
        stored("Unlock failed"), stored("Unlock##event"),
        stored("Command line \(StoredTemplate.slot)"), stored("Mcp server \(StoredTemplate.slot)"),
    ]
}
