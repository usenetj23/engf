public enum ServiceNames {
    private static let more: [(name: String, domains: [String])] = [
        ("Spotify", ["spotify.com", "scdn.co", "spotifycdn.com"]),
        ("YouTube", ["youtube.com", "youtu.be", "ytimg.com", "youtube-nocookie.com"]),
        ("Netflix", ["netflix.com", "nflxvideo.net", "nflxext.com"]),
        ("Prime Video", ["primevideo.com", "aiv-cdn.net", "pv-cdn.net"]),
        ("Disney+", ["disneyplus.com", "dssott.com"]),
        ("Twitch", ["twitch.tv", "ttvnw.net", "jtvnw.net"]),
        ("SoundCloud", ["soundcloud.com", "sndcdn.com"]),
        ("Vimeo", ["vimeo.com", "vimeocdn.com"]),
        ("Steam", ["steampowered.com", "steamcommunity.com", "steamstatic.com", "steamcontent.com", "steamusercontent.com"]),
        ("Epic Games", ["epicgames.com"]),
        ("iCloud", ["icloud.com", "icloud-content.com"]),
        ("Apple Media", ["mzstatic.com"]),
        ("GitHub", ["github.com", "githubusercontent.com", "githubassets.com"]),
        ("GitLab", ["gitlab.com"]),
        ("Docker", ["docker.com", "docker.io"]),
        ("npm", ["npmjs.com", "npmjs.org"]),
        ("PyPI", ["pypi.org", "pythonhosted.org"]),
        ("crates.io", ["crates.io"]),
        ("Homebrew", ["brew.sh"]),
        ("JetBrains", ["jetbrains.com"]),
        ("Atlassian", ["atlassian.com", "atlassian.net"]),
        ("Trello", ["trello.com"]),
        ("Stack Overflow", ["stackoverflow.com"]),
        ("Hugging Face", ["huggingface.co"]),
        ("Zoom", ["zoom.us"]),
        ("Webex", ["webex.com"]),
        ("Signal", ["signal.org"]),
        ("Notion", ["notion.so", "notion.com"]),
        ("Figma", ["figma.com"]),
        ("Canva", ["canva.com"]),
        ("1Password", ["1password.com"]),
        ("Bitwarden", ["bitwarden.com"]),
        ("PayPal", ["paypal.com"]),
        ("Allegro", ["allegro.pl", "allegroimg.com"]),
        ("Wikipedia", ["wikipedia.org", "wikimedia.org"]),
        ("Let's Encrypt", ["letsencrypt.org", "lencr.org"]),
    ]

    static let all: [(name: String, domains: [String])] =
        ServiceCatalog.all.filter { $0.category != .telemetry }.map { service in
            (service.name, (service.domains + service.hosts).filter { domain in !companies.contains { $0.domains.contains(domain) } })
        } + companies + more

    private static let companies: [(name: String, domains: [String])] = [
        ("Meta", ["fbcdn.net"]), ("OpenAI", ["openai.com"]), ("Anthropic", ["anthropic.com"]),
    ]

    private static let list = DomainList(all.enumerated().flatMap { number, service in service.domains.map { ($0, number) } })
    private static let folded = all.map { (name: $0.name.lowercased(), domains: $0.domains) }

    public static func name(of host: String?) -> String? {
        guard let host, !host.isEmpty else { return nil }
        return list.number(of: DomainName.normalize(host)).map { all[$0].name }
    }

    static func domains(named text: String) -> [String] {
        let text = text.lowercased()
        return text.isEmpty ? [] : folded.filter { $0.name.contains(text) }.flatMap(\.domains)
    }
}
