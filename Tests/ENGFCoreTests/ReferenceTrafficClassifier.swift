import Foundation
import Testing
@testable import ENGFCore

@Suite struct TrafficCategoryReferenceTests {
    @Test("The library decides as Swift did for every name in the lists, around them, and by every port")
    func sameAsBefore() {
        let known = ReferenceTrafficClassifier.trackerDomains + ReferenceTrafficClassifier.cdnDomains
        var names: [String] = ["", ".", "net", "192.0.2.1", "::1", "2001:db8::1", "zażółć.example", "ΑΣ.doubleclick.net", "a b", "doubleclick.net:443"]
        for name in known {
            names += [name, "a.\(name)", "x\(name)", "a.b.\(name.uppercased()).", "\(name).example", " \(name)", String(name.dropFirst())]
        }
        for name in names {
            for port: UInt16 in [0, 22, 53, 80, 443, 8443] {
                let before = ReferenceTrafficClassifier.classify(host: name, ip: "198.51.100.1", port: port, transport: .tcp).category
                #expect(TrafficCategory(host: name, port: port) == before, "\(name) \(port)")
            }
        }
        for port in UInt16.min ... .max {
            for transport: TransportProtocol in [.tcp, .udp, .quic] {
                let before = ReferenceTrafficClassifier.classify(host: nil, ip: "198.51.100.1", port: port, transport: transport)
                let now = (TrafficCategory(host: nil, port: port), TrafficCategory.service(port: port, transport: transport))
                if now.0 != before.category || now.1 != before.label { Issue.record("\(port) \(transport): \(now), before \(before)") }
            }
        }
    }
}

enum ReferenceTrafficClassifier {

    static let trackerDomains: [String] = [
        "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com",
        "facebook.com", "fbcdn.net", "facebook.net", "amazon-adsystem.com",
        "scorecardresearch.com", "quantserve.com", "hotjar.com", "mixpanel.com",
        "segment.io", "segment.com", "ads.twitter.com", "analytics.twitter.com",
        "ads.linkedin.com", "snap.licdn.com", "bat.bing.com", "clarity.ms",
        "newrelic.com", "nr-data.net", "sentry.io", "app-measurement.com",
        "demdex.net", "omtrdc.net", "2o7.net", "matomo.cloud",
        "plausible.io", "criteo.com", "criteo.net", "taboola.com",
        "outbrain.com", "moatads.com", "adsrvr.org", "adnxs.com",
        "rubiconproject.com", "pubmatic.com", "openx.net", "smartadserver.com",
        "tealiumiq.com", "branch.io", "appsflyer.com", "adjust.com",
        "kochava.com", "flurry.com", "umeng.com", "count.ly",
        "optimizely.com", "fullstory.com", "mouseflow.com", "crazyegg.com",
        "luckyorange.com", "pendo.io", "heap.io", "amplitude.com",
        "logrocket.com", "datadoghq.com", "intercom.io", "intercomcdn.com",
        "zdassets.com", "bugsnag.com", "onetrust.com", "cookielaw.org",
        "trustarc.com", "quantcast.com", "exelator.com", "bluekai.com",
        "rlcdn.com", "tapad.com", "liveramp.com", "mediamath.com",
        "bidswitch.net", "casalemedia.com", "indexww.com", "spotxchange.com",
        "sharethrough.com", "yieldmo.com", "triplelift.com", "33across.com",
        "adform.net", "serving-sys.com", "flashtalking.com", "sizmek.com",
        "chartbeat.com", "parsely.com", "comscore.com", "ns1.com",
        "imrworldwide.com", "nielsen.com", "waardex.com", "advertising.com",
        "adcolony.com", "inmobi.com", "vungle.com", "unity3d.com",
        "ironsrc.com", "applovin.com", "moloco.com", "singular.net",
        "tiktok.com", "byteoversea.com", "analytics.yahoo.com", "yahooapis.com",
        "scorecardresearch.net", "cxense.com", "tiqcdn.com", "permutive.com",
        "graphql.facebook.com", "connect.facebook.net", "pixel.facebook.com", "ads-api.twitter.com",
        "ads.snapchat.com", "tr.snapchat.com", "business-api.tiktok.com", "analytics.tiktok.com",
        "ads.pinterest.com", "widgets.pinterest.com", "ads-api.reddit.com", "alb.reddit.com",
        "events.reddit.com", "metrics.roku.com", "ads.hulu.com", "ads.netflix.com",
        "metrics.apple.com", "metrics.icloud.com", "analytics.edgekey.net", "airbrake.io",
        "analytics.google.com", "braze.com", "cdninstagram.com", "crashlytics.com",
        "dc.services.microsoft.com", "graph.instagram.com", "iubenda.com", "klaviyo.com",
        "launchdarkly.com", "metrics.samsung.com", "mopub.com", "oca.name",
        "oca.online", "oca.us", "oca.world", "openreplay.com",
        "rollbar.com", "sc-static.net", "settings-win.data.microsoft.com", "statsig.io",
        "telemetry.mozilla.org", "vortex-win.data.microsoft.com", "vortex.data.microsoft.com",
    ]
    static let cdnDomains: [String] = [
        "cloudflare.com", "cloudflare.net", "cloudfront.net", "akamaiedge.net", "akamai.net",
        "akamaized.net", "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net",
        "edgecastcdn.net", "azureedge.net", "cdn77.org", "stackpathdns.com",
        "incapdns.net", "impervadns.net", "gcdn.co", "cdnhwc1.com",
        "b-cdn.net", "jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        "googleapis.com", "gstatic.com", "googlevideo.com", "ytimg.com",
        "ggpht.com", "windows.net", "msecnd.net", "licdn.com",
        "pinimg.com", "twimg.com", "cdninstagram.com", "fbcdn.net",
        "netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com",
        "nflxext.com", "spotifycdn.com", "scdn.co", "videodelivery.net",
        "vod-adaptive.akamaized.net", "live.net", "office.net", "apple-mapkit.apple.com",
        "icloud-content.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com",
        "digicert.com", "verisign.com", "akadns.net", "cloudflare-dns.com",
        "dns.google", "quad9.net", "opendns.com", "llnwd.net",
        "hwcdn.net", "kxcdn.com", "footprint.net", "edgecast.net",
        "ecscdn.net",
    ]
    static let trackerSet: Set<String> = Set(trackerDomains)
    static let cdnSet: Set<String> = Set(cdnDomains)
    static let portLabels: [UInt16: String] = [
        80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 21: "FTP", 25: "SMTP",
        3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    ]
    static func classify(host: String?, ip: String, port: UInt16, transport: TransportProtocol) -> (label: String, category: TrafficCategory) {
        let isQUIC = port == 443 && (transport == .udp || transport == .quic)
        let label = isQUIC ? "QUIC/HTTP3" : (portLabels[port] ?? PortServices.name(for: port)?.uppercased() ?? transport.title)

        if let host, host != ip, IPAddress(host) == nil {
            if matches(host: host, domains: trackerSet) {
                return (label, .tracking)
            }
            if matches(host: host, domains: cdnSet) {
                return (label, .cdn)
            }
        }

        switch port {
        case 443: return (label, .safe)
        case 80: return (label, .safe)
        case 53: return (label, .dns)
        case 22: return (label, .admin)
        default: return (label, .unknown)
        }
    }
    static func matches(host: String, domains: Set<String>) -> Bool {
        let labels = DomainName.normalize(host).split(separator: ".")
        guard !labels.isEmpty else { return false }
        for start in 0 ..< labels.count where domains.contains(labels[start...].joined(separator: ".")) {
            return true
        }
        return false
    }
}
