import Foundation

public enum BlocklistSubscription {
    public static let defaultRefreshInterval: TimeInterval = 86_400
    public static let minimumRefreshInterval: TimeInterval = 3_600
    public static let maximumRefreshInterval: TimeInterval = 7 * 86_400

    public static let presets: [(name: String, url: String)] = [
        (name: "HaGeZi Multi Light", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/light-onlydomains.txt"),
        (name: "HaGeZi Multi Normal", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt"),
        (name: "Steven Black hosts", url: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"),
        (name: "Peter Lowe ad servers", url: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=hosts&showintro=0&mimetype=plaintext"),
        (name: "CERT Polska domains", url: "https://hole.cert.pl/domains/v2/domains.txt"),
        (name: "HaGeZi Threat Intelligence Feeds (medium)", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium-onlydomains.txt"),
        (name: "KADhosts", url: "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt"),
        (name: "Tor exit nodes (Tor Project)", url: "https://check.torproject.org/torbulkexitlist"),
        (name: "Botnet command servers (Feodo Tracker)", url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"),
        (name: "DoH, VPN and proxy bypass (HaGeZi)", url: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass-onlydomains.txt"),
    ]

    public static func isDue(updatedAt: Date, interval: TimeInterval?, now: Date) -> Bool {
        Due.isDue(updatedAt, every: interval ?? defaultRefreshInterval, now: now)
    }
}
