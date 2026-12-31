import Foundation
import CryptoKit

public struct InternetService: Sendable, Hashable, Identifiable {
    public enum Category: String, Sendable, CaseIterable, Identifiable {
        case remoteAccess = "Remote Access"
        case vpn = "VPN"
        case social = "Social Networks"
        case messaging = "Messaging"
        case ai = "AI Assistants"
        case encryptedDNS = "Encrypted DNS"
        case fileSharing = "File Sharing"
        case crypto = "Cryptocurrency"
        case telemetry = "App Telemetry"
        public var id: String { rawValue }

        public var title: String {
            switch self {
            case .remoteAccess: tr("Remote Access")
            case .vpn: "VPN"
            case .social: tr("Social Networks")
            case .messaging: tr("Messaging")
            case .ai: tr("AI Assistants")
            case .encryptedDNS: tr("Encrypted DNS")
            case .fileSharing: tr("File Sharing")
            case .crypto: tr("Cryptocurrency")
            case .telemetry: tr("App Telemetry")
            }
        }
    }

    public var id: String
    public var name: String
    public var category: Category
    public var domains: [String]
    public var hosts: [String]
    public var bundleIDs: [String]
    public var developer: DeveloperRef?

    init(_ id: String, _ name: String, _ category: Category, _ domains: [String] = [], hosts: [String] = [], apps: [String] = [],
         developer: DeveloperRef? = nil) {
        self.developer = developer
        self.id = id; self.name = name; self.category = category
        self.domains = domains; self.hosts = hosts; self.bundleIDs = apps
    }
}

public enum ServiceCatalog {
    public static let groupID = UUID(uuidString: "5E47CE50-0000-4000-8000-00000000B10C")!
    public static let groupName = stored("Blocked Services")

    public static let all: [InternetService] = [
        .init("teamviewer", "TeamViewer", .remoteAccess, ["teamviewer.com"], apps: ["com.teamviewer.TeamViewer"]),
        .init("anydesk", "AnyDesk", .remoteAccess, ["anydesk.com"], apps: ["com.philandro.anydesk"]),
        .init("realvnc", "RealVNC", .remoteAccess, ["realvnc.com", "vnc.com"]),
        .init("rustdesk", "RustDesk", .remoteAccess, ["rustdesk.com"], apps: ["com.carriez.rustdesk"]),
        .init("splashtop", "Splashtop", .remoteAccess, ["splashtop.com"]),
        .init("logmein", "LogMeIn", .remoteAccess, ["logmein.com", "logmeinrescue.com"]),
        .init("chromeremotedesktop", "Chrome Remote Desktop", .remoteAccess,
              hosts: ["remotedesktop.google.com", "remotedesktop-pa.googleapis.com"]),

        .init("protonvpn", "Proton VPN", .vpn, ["protonvpn.com", "protonvpn.net"], apps: ["ch.protonvpn.mac"]),
        .init("mullvad", "Mullvad", .vpn, ["mullvad.net"], apps: ["net.mullvad.vpn"]),
        .init("nordvpn", "NordVPN", .vpn, ["nordvpn.com"], apps: ["com.nordvpn.macos"]),
        .init("expressvpn", "ExpressVPN", .vpn, ["expressvpn.com"]),
        .init("surfshark", "Surfshark", .vpn, ["surfshark.com"]),
        .init("tailscale", "Tailscale", .vpn, ["tailscale.com"], apps: ["io.tailscale.ipn.macos"]),

        .init("facebook", "Facebook", .social, ["facebook.com", "facebook.net", "fbcdn.net", "fb.com"]),
        .init("instagram", "Instagram", .social, ["instagram.com", "cdninstagram.com"]),
        .init("x", "X (Twitter)", .social, ["x.com", "twitter.com", "twimg.com"]),
        .init("tiktok", "TikTok", .social, ["tiktok.com", "tiktokcdn.com", "tiktokv.com"]),
        .init("linkedin", "LinkedIn", .social, ["linkedin.com", "licdn.com"]),
        .init("snapchat", "Snapchat", .social, ["snapchat.com", "snap.com", "sc-cdn.net"]),
        .init("reddit", "Reddit", .social, ["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"]),
        .init("pinterest", "Pinterest", .social, ["pinterest.com", "pinimg.com"]),

        .init("whatsapp", "WhatsApp", .messaging, ["whatsapp.com", "whatsapp.net"], apps: ["net.whatsapp.WhatsApp"]),
        .init("telegram", "Telegram", .messaging, ["telegram.org", "telegram.me", "t.me"],
              apps: ["ru.keepcoder.Telegram", "org.telegram.desktop"]),
        .init("discord", "Discord", .messaging, ["discord.com", "discordapp.com", "discordapp.net", "discord.gg"],
              apps: ["com.hnc.Discord"]),
        .init("slack", "Slack", .messaging, ["slack.com", "slack-edge.com", "slack-msgs.com"], apps: ["com.tinyspeck.slackmacgap"]),

        .init("chatgpt", "ChatGPT", .ai, ["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"], apps: ["com.openai.chat"]),
        .init("claude", "Claude", .ai, ["claude.ai", "anthropic.com"], apps: ["com.anthropic.claudefordesktop"]),
        .init("gemini", "Gemini", .ai, hosts: ["gemini.google.com"]),
        .init("copilot", "Microsoft Copilot", .ai, hosts: ["copilot.microsoft.com"]),
        .init("characterai", "Character.AI", .ai, ["character.ai"]),

        .init("doh-google", "Google DNS", .encryptedDNS, hosts: ["dns.google"]),
        .init("doh-cloudflare", "Cloudflare DNS", .encryptedDNS, ["cloudflare-dns.com"], hosts: ["one.one.one.one"]),
        .init("doh-quad9", "Quad9", .encryptedDNS, hosts: ["dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net"]),
        .init("doh-adguard", "AdGuard DNS", .encryptedDNS, ["adguard-dns.com"], hosts: ["dns.adguard.com"]),
        .init("doh-cleanbrowsing", "CleanBrowsing", .encryptedDNS, hosts: ["doh.cleanbrowsing.org"]),
        .init("doh-opendns", "OpenDNS", .encryptedDNS, hosts: ["doh.opendns.com"]),
        .init("doh-nextdns", "NextDNS", .encryptedDNS, hosts: ["dns.nextdns.io"]),
        .init("doh-comcast", "Comcast DNS", .encryptedDNS, hosts: ["doh.xfinity.com"]),

        .init("dropbox", "Dropbox", .fileSharing, ["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"]),
        .init("wetransfer", "WeTransfer", .fileSharing, ["wetransfer.com", "we.tl"]),
        .init("mega", "MEGA", .fileSharing, ["mega.nz", "mega.co.nz", "mega.io"]),

        .init("binance", "Binance", .crypto, ["binance.com"]),
        .init("coinbase", "Coinbase", .crypto, ["coinbase.com"]),
        .init("kraken", "Kraken", .crypto, ["kraken.com"]),

        .init("telemetry-microsoft", "Microsoft Telemetry (Office, Edge, VS Code)", .telemetry, ["events.data.microsoft.com"],
              hosts: ["mobile.pipe.aria.microsoft.com", "nexus.officeapps.live.com", "nexusrules.officeapps.live.com", "watson.microsoft.com"]),
        .init("telemetry-adobe", "Adobe Telemetry", .telemetry, hosts: ["hz-telemetry.adobe.io"]),
        .init("telemetry-slack", "Slack Telemetry", .telemetry, ["slackb.com"]),
        .init("telemetry-firefox", "Firefox Telemetry", .telemetry, hosts: ["incoming.telemetry.mozilla.org", "crash-reports.mozilla.com"]),
        .init("telemetry-brave", "Brave Telemetry", .telemetry,
              hosts: ["p3a-json.brave.com", "star-randsrv.bsg.brave.com", "usage-ping.brave.com", "cr.brave.com"]),
        .init("telemetry-google", "Google Telemetry (Chrome network reports, Gemini)", .telemetry,
              hosts: ["play.googleapis.com", "beacons.gcp.gvt2.com", "beacons.gvt2.com", "beacons2.gvt2.com", "beacons3.gvt2.com",
                      "beacons4.gvt2.com", "beacons5.gvt2.com", "beacons5.gvt3.com"],
              developer: DeveloperRef(teamID: "EQHXZ8M8AV", name: "Google LLC")),
        .init("telemetry-safari", "Safari and Spotlight Telemetry", .telemetry, hosts: ["chickadee.smoot.apple.com", "fbs.smoot.apple.com"]),
        .init("telemetry-docker", "Docker Desktop Telemetry", .telemetry, hosts: ["api.segment.io", "cdn.segment.com"],
              developer: DeveloperRef(teamID: "9BNSXJN65R", name: "Docker Inc")),
        .init("telemetry-claude", "Claude Telemetry", .telemetry, ["sentry.io"],
              hosts: ["browser-intake-datadoghq.com", "browser-intake-us5-datadoghq.com", "http-intake.logs.us5.datadoghq.com"],
              developer: DeveloperRef(teamID: "Q6L2SF6YDW", name: "Anthropic PBC")),
        .init("telemetry-copilot", "GitHub Copilot Telemetry", .telemetry, hosts: ["copilot-telemetry.githubusercontent.com", "collector.github.com"]),
        .init("telemetry-homebrew", "Homebrew Analytics", .telemetry, hosts: ["analytics.brew.sh"]),
    ]

    public static func service(_ id: String) -> InternetService? { all.first { $0.id == id } }

    public static func group(sortOrder: Int) -> RuleGroup {
        RuleGroup(id: groupID, name: groupName, color: .red, sortOrder: sortOrder)
    }

    public static func rules(for service: InternetService, apps: [AppRef], createdAt: Date) -> [Rule] {
        func rule(_ key: String, _ app: AppMatcher, _ server: ServerMatcher) -> Rule {
            Rule(id: id(service, key), notes: stored("Blocked service: \(service.name)"), action: .deny,
                 condition: RuleCondition(app: app, server: server, port: .any, transport: .any, direction: .outgoing),
                 createdAt: createdAt, groupID: groupID)
        }
        let programs = service.developer.map(AppMatcher.developer) ?? .any
        return service.domains.map { rule("domain \($0)", programs, .domain($0)) }
            + service.hosts.map { rule("host \($0)", programs, .host($0)) }
            + apps.compactMap { ref in
                guard let bundleID = ref.bundleID, service.bundleIDs.contains(bundleID) else { return nil }
                return rule("app \(bundleID)", .app(ref), .any)
            }
    }

    public static func ruleIDs(for service: InternetService) -> Set<UUID> {
        Set((service.domains.map { "domain \($0)" } + service.hosts.map { "host \($0)" } + service.bundleIDs.map { "app \($0)" })
            .map { id(service, $0) })
    }

    private static func id(_ service: InternetService, _ key: String) -> UUID {
        var b = Array(SHA256.hash(data: Data("engf service \(service.id) \(key)".utf8)).prefix(16))
        b[6] = b[6] & 0x0F | 0x50
        b[8] = b[8] & 0x3F | 0x80
        return UUID(uuid: (b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }
}
