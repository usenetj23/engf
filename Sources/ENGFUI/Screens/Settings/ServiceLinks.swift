import SwiftUI
import ENGFCore

struct ServiceLinks {
    var account: (title: String, url: String)?
    var key: (title: String, url: String)?

    static func of(_ provider: ThreatIntelProvider) -> ServiceLinks? {
        switch provider {
        case .none: nil
        case .abuseipdb: keyed("https://www.abuseipdb.com/register", "https://www.abuseipdb.com/account/api")
        case .otx: keyed("https://otx.alienvault.com/", "https://otx.alienvault.com/api")
        case .virustotal: keyed("https://www.virustotal.com/gui/join-us", "https://www.virustotal.com/gui/my-apikey")
        case .opencti: ServiceLinks(account: (tr("Documentation"), "https://docs.opencti.io/latest/"))
        }
    }

    static var shodan: ServiceLinks { keyed("https://account.shodan.io/register", "https://account.shodan.io/") }
    static var censys: ServiceLinks { ServiceLinks(account: (tr("Open Censys Platform"), "https://platform.censys.io/")) }
    static var urlscan: ServiceLinks { keyed("https://urlscan.io/user/signup", "https://urlscan.io/user/profile/") }
    static var openHash: ServiceLinks { ServiceLinks(account: (tr("Open Atomdrift API"), "https://api.atomdrift.org/")) }

    static func of(_ provider: AIProvider) -> ServiceLinks? {
        switch provider {
        case .apple: nil
        case .custom: ServiceLinks(account: (tr("Get oMLX"), "https://omlx.ai"), key: (tr("Get LM Studio"), "https://lmstudio.ai/download"))
        case .ollama: ServiceLinks(account: (tr("Get Ollama"), "https://ollama.com/download"))
        case .openai: ServiceLinks(key: (tr("Get an API key"), "https://platform.openai.com/api-keys"))
        case .anthropic: ServiceLinks(key: (tr("Get an API key"), "https://platform.claude.com/settings/keys"))
        case .gemini: ServiceLinks(key: (tr("Get an API key"), "https://aistudio.google.com/apikey"))
        case .openrouter: ServiceLinks(key: (tr("Get an API key"), "https://openrouter.ai/keys"))
        }
    }

    private static func keyed(_ account: String, _ key: String) -> ServiceLinks {
        ServiceLinks(account: (tr("Create an account"), account), key: (tr("Get an API key"), key))
    }
}

struct ServiceLinksRow: View {
    let links: ServiceLinks?

    var body: some View {
        if let links {
            HStack(spacing: Theme.Spacing.l) {
                ForEach([links.account, links.key].compactMap { $0 }, id: \.url) { link in
                    if let url = URL(string: link.url) {
                        Link(link.title, destination: url)
                            .help(url.host().map { tr("Open \($0) in your browser. eNGF sends no address and no key.") }
                                ?? tr("Open the service in your browser. eNGF sends no address and no key."))
                    }
                }
            }
        }
    }
}
