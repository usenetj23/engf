
use crate::dns::normalize;

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Unknown,
    Safe,
    Tracking,
    Delivery,
    Dns,
    Admin,
}

const TRACKERS: &[&str] = &[
    "doubleclick.net", "googlesyndication.com", "google-analytics.com", "googletagmanager.com", "facebook.com",
    "fbcdn.net", "facebook.net", "amazon-adsystem.com", "scorecardresearch.com", "quantserve.com", "hotjar.com",
    "mixpanel.com", "segment.io", "segment.com", "ads.twitter.com", "analytics.twitter.com", "ads.linkedin.com",
    "snap.licdn.com", "bat.bing.com", "clarity.ms", "newrelic.com", "nr-data.net", "sentry.io", "app-measurement.com",
    "demdex.net", "omtrdc.net", "2o7.net", "matomo.cloud", "plausible.io", "criteo.com", "criteo.net", "taboola.com",
    "outbrain.com", "moatads.com", "adsrvr.org", "adnxs.com", "rubiconproject.com", "pubmatic.com", "openx.net",
    "smartadserver.com", "tealiumiq.com", "branch.io", "appsflyer.com", "adjust.com", "kochava.com", "flurry.com",
    "umeng.com", "count.ly", "optimizely.com", "fullstory.com", "mouseflow.com", "crazyegg.com", "luckyorange.com",
    "pendo.io", "heap.io", "amplitude.com", "logrocket.com", "datadoghq.com", "intercom.io", "intercomcdn.com",
    "zdassets.com", "bugsnag.com", "onetrust.com", "cookielaw.org", "trustarc.com", "quantcast.com", "exelator.com",
    "bluekai.com", "rlcdn.com", "tapad.com", "liveramp.com", "mediamath.com", "bidswitch.net", "casalemedia.com",
    "indexww.com", "spotxchange.com", "sharethrough.com", "yieldmo.com", "triplelift.com", "33across.com",
    "adform.net", "serving-sys.com", "flashtalking.com", "sizmek.com", "chartbeat.com", "parsely.com", "comscore.com",
    "ns1.com", "imrworldwide.com", "nielsen.com", "waardex.com", "advertising.com", "adcolony.com", "inmobi.com",
    "vungle.com", "unity3d.com", "ironsrc.com", "applovin.com", "moloco.com", "singular.net", "tiktok.com",
    "byteoversea.com", "analytics.yahoo.com", "yahooapis.com", "scorecardresearch.net", "cxense.com", "tiqcdn.com",
    "permutive.com", "graphql.facebook.com", "connect.facebook.net", "pixel.facebook.com", "ads-api.twitter.com",
    "ads.snapchat.com", "tr.snapchat.com", "business-api.tiktok.com", "analytics.tiktok.com", "ads.pinterest.com",
    "widgets.pinterest.com", "ads-api.reddit.com", "alb.reddit.com", "events.reddit.com", "metrics.roku.com",
    "ads.hulu.com", "ads.netflix.com", "metrics.apple.com", "metrics.icloud.com", "analytics.edgekey.net",
    "airbrake.io", "analytics.google.com", "braze.com", "cdninstagram.com", "crashlytics.com",
    "dc.services.microsoft.com", "graph.instagram.com", "iubenda.com", "klaviyo.com", "launchdarkly.com",
    "metrics.samsung.com", "mopub.com", "oca.name", "oca.online", "oca.us", "oca.world", "openreplay.com",
    "rollbar.com", "sc-static.net", "settings-win.data.microsoft.com", "statsig.io", "telemetry.mozilla.org",
    "vortex-win.data.microsoft.com", "vortex.data.microsoft.com",
];

const DELIVERY: &[&str] = &[
    "cloudflare.com", "cloudflare.net", "cloudfront.net", "akamaiedge.net", "akamai.net", "akamaized.net",
    "edgekey.net", "edgesuite.net", "fastly.net", "fastlylb.net", "edgecastcdn.net", "azureedge.net", "cdn77.org",
    "stackpathdns.com", "incapdns.net", "impervadns.net", "gcdn.co", "cdnhwc1.com", "b-cdn.net", "jsdelivr.net",
    "unpkg.com", "cdnjs.cloudflare.com", "googleapis.com", "gstatic.com", "googlevideo.com", "ytimg.com", "ggpht.com",
    "windows.net", "msecnd.net", "licdn.com", "pinimg.com", "twimg.com", "cdninstagram.com", "fbcdn.net",
    "netflix.com", "nflxvideo.net", "nflximg.net", "nflximg.com", "nflxext.com", "spotifycdn.com", "scdn.co",
    "videodelivery.net", "vod-adaptive.akamaized.net", "live.net", "office.net", "apple-mapkit.apple.com",
    "icloud-content.com", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "digicert.com", "verisign.com",
    "akadns.net", "cloudflare-dns.com", "dns.google", "quad9.net", "opendns.com", "llnwd.net", "hwcdn.net",
    "kxcdn.com", "footprint.net", "edgecast.net", "ecscdn.net",
];

pub fn kind(host: &str, port: u16) -> Kind {
    let host = normalize(host);
    let is_in = |names: &[&str]| {
        names.iter().any(|name| host.strip_suffix(name).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')))
    };
    if is_in(TRACKERS) {
        return Kind::Tracking;
    }
    if is_in(DELIVERY) {
        return Kind::Delivery;
    }
    match port {
        443 | 80 => Kind::Safe,
        53 => Kind::Dns,
        22 => Kind::Admin,
        _ => Kind::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_count_before_ports() {
        for (host, port, expected) in [
            ("ads.doubleclick.net", 443, Kind::Tracking),
            ("DoubleClick.net.", 22, Kind::Tracking),
            ("scontent.cdninstagram.com", 443, Kind::Tracking),
            ("cdn.jsdelivr.net", 443, Kind::Delivery),
            ("api.cloudflare.com", 8443, Kind::Delivery),
            ("notdoubleclick.net", 443, Kind::Safe),
            ("doubleclick.net.example", 40_123, Kind::Unknown),
            ("net", 80, Kind::Safe),
            ("", 53, Kind::Dns),
            ("", 22, Kind::Admin),
            ("10.0.0.4", 8443, Kind::Unknown),
        ] {
            assert_eq!(kind(host, port), expected, "{host}:{port}");
        }
    }

    #[test]
    fn every_name_is_written_as_it_is_compared() {
        for name in TRACKERS.iter().chain(DELIVERY) {
            assert_eq!(normalize(name), *name);
            assert_ne!(kind(&format!("a.{name}"), 0), Kind::Unknown);
        }
    }
}
