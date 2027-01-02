import ENGFRust
import Foundation

public enum BlocklistDownload {
    public static let refreshInterval: TimeInterval = 7 * 86_400
    public static let retryInterval: TimeInterval = 3600

    public static func isShrunken(_ count: Int, from previous: Int) -> Bool {
        engf_list_is_shrunken(Int64(count), Int64(previous))
    }

    public enum Failure: Error, Equatable, Sendable, LocalizedError {
        case notHTTPS
        case leadsInside
        case http(Int)
        case tooLarge
        case tooManyEntries
        case empty(rejectedLines: Int)
        case coversTooMuch
        case notText
        case webPage
        case notModified

        public var errorDescription: String? {
            switch self {
            case .notHTTPS: tr("eNGF only downloads lists over HTTPS.")
            case .leadsInside: tr("The server redirects to an address on your own network.")
            case .http(let code): tr("The server answered with status \(code).")
            case .tooLarge: tr("The list is larger than \(BlocklistParser.maxBytes / 1_048_576) MB.")
            case .tooManyEntries: tr("The list has more than \(BlocklistParser.maxEntries.formatted()) entries.")
            case .empty(let rejected):
                rejected > 0 ? tr("The download has no domains, addresses or ranges eNGF can read (\(rejected) lines skipped).")
                             : tr("The download is empty.")
            case .coversTooMuch: tr("The address ranges of the list together cover too much of the Internet.")
            case .notText: tr("The download is not a text file.")
            case .webPage: tr("The address returned a web page, not a list.")
            case .notModified: tr("The list has not changed.")
            }
        }
    }

    public struct Validators: Sendable, Equatable, Codable {
        public var etag: String?
        public var lastModified: String?
        public init(etag: String? = nil, lastModified: String? = nil) { self.etag = etag; self.lastModified = lastModified }
        public var isEmpty: Bool { (etag ?? "").isEmpty && (lastModified ?? "").isEmpty }
    }

    public struct Offer: Sendable, Hashable, Identifiable {
        public var name: String
        public var summary: String
        public var url: URL
        public var csvColumn: Int?
        public var id: URL { url }
    }

    public static var offers: [Offer] { [
        Offer(name: "HaGeZi Light", summary: tr("Ads, tracking, metrics and phishing, with very little that sites need. About 80,000 domains."),
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light.txt")!),
        Offer(name: "HaGeZi Normal", summary: tr("All-round protection against ads, tracking, metrics, phishing and malware. About 180,000 domains."),
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi.txt")!),
        Offer(name: "HaGeZi Pro", summary: tr("Everything in Normal and more trackers and telemetry, also of browsers and of analytics built into apps. Choose it instead of Light or Normal."),
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.txt")!),
        Offer(name: "HaGeZi Threat Intelligence Mini", summary: tr("Malware, phishing, scam and cryptojacking domains seen recently. About 170,000 domains."),
              url: URL(string: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini.txt")!),
        Offer(name: "HaGeZi Threat Intelligence Medium", summary: tr("The abuse.ch and partner threat feeds at the medium tier, refreshed daily. About 364,000 domains."),
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/tif.medium.txt")!),
        Offer(name: "HaGeZi Fake", summary: tr("Fake shops, fake streaming sites, subscription traps and other scam domains. About 11,000 domains."),
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/fake.txt")!),
        Offer(name: "HaGeZi DoH/VPN/TOR/Proxy Bypass", summary: tr("Domains of encrypted-DNS services, VPNs, TOR entry points and proxies; stops workarounds around your DNS, not malware. About 16,000 domains."),
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/doh-vpn-proxy-bypass.txt")!),
        Offer(name: "HaGeZi Apple Tracker", summary: tr("Usage data, diagnostics and ads of macOS and Apple's apps. Includes addresses Apple lists for reporting and hardware checks. About 100 domains."),
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.apple.txt")!),
        Offer(name: "HaGeZi Windows/Office Tracker", summary: tr("Usage data and ads of Windows, Office, Edge and other Microsoft apps. About 400 domains."),
              url: URL(string: "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.winoffice.txt")!),
        Offer(name: "CERT Polska Domains", summary: tr("The Polish CERT's feed of domains used in attacks against Polish organisations, updated by CERT Polska. About 127,000 domains."),
              url: URL(string: "https://hole.cert.pl/domains/v2/domains.txt")!),
        Offer(name: "KADhosts", summary: tr("A community hosts file of ads, trackers and malware domains. About 51,000 hosts."),
              url: URL(string: "https://raw.githubusercontent.com/FiltersHeroes/KADhosts/master/KADhosts.txt")!),
        Offer(name: "Phishing Army", summary: tr("Phishing domains, refreshed daily. About 146,000 domains."),
              url: URL(string: "https://phishing.army/download/phishing_army_blocklist.txt")!),
        Offer(name: "OISD Small", summary: tr("Ads, tracking and malware, tuned to break nothing. About 60,000 domains."),
              url: URL(string: "https://small.oisd.nl/domainswild")!),
        Offer(name: "OISD Big", summary: tr("The full OISD list of ads, tracking, malware and phishing. About 210,000 domains."),
              url: URL(string: "https://big.oisd.nl/domainswild")!),
        Offer(name: "Steven Black Unified Hosts", summary: tr("Ads and malware hosts merged from several curated sources. About 80,000 hosts."),
              url: URL(string: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts")!),
        Offer(name: "Peter Lowe’s Ad and Tracking Servers", summary: tr("A small, long-running list of ad and tracking servers. About 3,500 domains."),
              url: URL(string: "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=0&mimetype=plaintext")!),
        Offer(name: "FeodoTracker C2 IPs", summary: tr("abuse.ch's list of the IPs behind the Feodo/Emotet botnet's command-and-control servers. Small and high-signal, refreshed several times a day."),
              url: URL(string: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt")!),
        Offer(name: "AbuseIPDB worst offenders (7 days)", summary: tr("IPv4 addresses reported to AbuseIPDB within 7 days at ~100% confidence. About 117,000 addresses; short windows keep false positives low."),
              url: URL(string: "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-7d.ipv4")!),
        Offer(name: "AbuseIPDB worst offenders (30 days)", summary: tr("IPv4 addresses reported to AbuseIPDB within 30 days at ~100% confidence. About 171,000 addresses; the longest window the list authors recommend."),
              url: URL(string: "https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4")!),
        Offer(name: "OpenPhish Phishing URLs", summary: tr("Full phishing URLs collected by OpenPhish, refreshed continuously. eNGF blocks the whole host of each URL."),
              url: URL(string: "https://openphish.com/feed.txt")!),
        Offer(name: "TweetFeed Phishing (week)", summary: tr("Phishing domains, URLs and IPs reported on Twitter/X during the last week. CSV feed; the indicator column is read automatically."),
              url: URL(string: "https://raw.githubusercontent.com/0xDanielLopez/TweetFeed/master/week.csv")!, csvColumn: 3),
        Offer(name: "NetAPI Compromised Domains", summary: tr("Domains confirmed compromised, cross-checked against sinkhole observations. CSV feed; the domain column is read automatically."),
              url: URL(string: "https://netapi.com/api2/?method=compromised&dataset_type=url&format=csv")!, csvColumn: 0),
        Offer(name: "Blocklist.de All Attackers", summary: tr("IPs reported for attacks, brute force and scanning by the blocklist.de community. Plain IPv4 list."),
              url: URL(string: "https://lists.blocklist.de/lists/all.txt")!),
        Offer(name: "CINS Army BadGuys", summary: tr("IPv4 addresses with the worst reputation per CINS (Collative Information Network Security). Plain list."),
              url: URL(string: "https://cinsscore.com/list/ci-badguys.txt")!),
        Offer(name: "BlocklistProject Ransomware", summary: tr("Domains tied to ransomware operations, maintained by BlocklistProject. Plain list."),
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/ransomware.txt")!),
        Offer(name: "BlocklistProject Phishing", summary: tr("Phishing domains maintained by BlocklistProject. Plain list."),
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/phishing.txt")!),
        Offer(name: "BlocklistProject Scam", summary: tr("Scam and fraud domains maintained by BlocklistProject. Plain list."),
              url: URL(string: "https://raw.githubusercontent.com/blocklistproject/Lists/master/scam.txt")!),
        Offer(name: "Malicious Domains FR", summary: tr("French aggregation of phishing and malware domains seen across many feeds; top-1M sites excluded to keep false positives down, refreshed hourly. First chunk: the most corroborated domains."),
              url: URL(string: "https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-aa.txt")!),
    ] }

    public static func subscriptionURL(_ text: String) -> URL? {
        var raw = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty, !raw.contains(where: \.isWhitespace) else { return nil }
        if !raw.contains("://") { raw = "https://" + raw }
        guard let url = URL(string: raw), url.scheme?.lowercased() == "https", let host = url.host(), !host.isEmpty,
              url.user() == nil, url.password() == nil else { return nil }
        return url
    }

    public static func subscriptionAddresses(_ text: String) -> (urls: [URL], rejected: [String]) {
        var urls: [URL] = [], rejected: [String] = []
        let words = text.split(whereSeparator: { $0.isWhitespace || $0 == "," }).map(String.init)
        for word in words {
            if let url = subscriptionURL(word), words.count == 1 || url.host()?.contains(".") == true { if !urls.contains(url) { urls.append(url) } } else { rejected.append(word) }
        }
        return (urls, rejected)
    }

    public static func isDue(_ list: Blocklist, now: Date) -> Bool {
        guard list.remoteURL != nil else { return false }
        return isDue(checkedAt: list.checkedAt, interval: list.chosenInterval ?? list.subscriptionInterval, hasFailed: list.lastError != nil, now: now)
    }

    static func isDue(checkedAt: Date?, interval: TimeInterval?, hasFailed: Bool, now: Date) -> Bool {
        engf_list_is_due(checkedAt?.timeIntervalSinceReferenceDate ?? .nan, interval ?? .nan, hasFailed, now.timeIntervalSinceReferenceDate)
    }

    public enum Taking: UInt8, Sendable { case same, replace, review, hold }

    public static func take(isShrunken: Bool, differs: Bool, isReviewed: Bool, hasEntries: Bool) -> Taking {
        Taking(rawValue: engf_list_take(isShrunken, differs, isReviewed, hasEntries)) ?? .hold
    }

    public static func isStale(_ list: Blocklist, now: Date) -> Bool {
        guard list.remoteURL != nil else { return false }
        return engf_list_is_stale(list.checkedAt?.timeIntervalSinceReferenceDate ?? .nan, list.chosenInterval ?? list.subscriptionInterval ?? .nan,
                                  list.lastError != nil, now.timeIntervalSinceReferenceDate)
    }

    public static func fetch(_ url: URL, auth: FeedAuth? = nil, csvColumn: Int? = nil,
                             validators: Validators? = nil) async throws -> BlocklistParser.Result {
        try await fetch(url, auth: auth, csvColumn: csvColumn, validators: validators, protocolClasses: nil)
    }

    static func fetch(_ url: URL, auth: FeedAuth?, csvColumn: Int?, validators: Validators?,
                      protocolClasses: [AnyClass]?) async throws -> BlocklistParser.Result {
        guard url.scheme?.lowercased() == "https" else { throw Failure.notHTTPS }
        let (data, received) = try await download(url, auth: auth, validators: validators, protocolClasses: protocolClasses)
        var result = try read(data, csvColumn: csvColumn)
        result.etag = received.etag
        result.lastModified = received.lastModified
        return result
    }

    static func listRequest(_ url: URL, auth: FeedAuth? = nil, validators: Validators? = nil) -> URLRequest {
        var request = URLRequest(url: url)
        request.setValue("text/plain, */*;q=0.1", forHTTPHeaderField: "Accept")
        if let etag = validators?.etag, !etag.isEmpty { request.setValue(etag, forHTTPHeaderField: "If-None-Match") }
        if let modified = validators?.lastModified, !modified.isEmpty { request.setValue(modified, forHTTPHeaderField: "If-Modified-Since") }
        if let auth, !auth.apiKey.isEmpty {
            request.setValue(auth.authorizationHeader, forHTTPHeaderField: "Authorization")
        }
        return request
    }

    static func read(_ data: Data, maxEntries: Int = BlocklistParser.maxEntries, csvColumn: Int? = nil) throws -> BlocklistParser.Result {
        if data.prefix(1024).contains(0) { throw Failure.notText }
        if startsWithWebPage(data) { throw Failure.webPage }
        let parsed = BlocklistParser.parse(data, maxEntries: maxEntries, csvColumn: csvColumn)
        if parsed.isOverLimit { throw Failure.tooManyEntries }
        guard !parsed.entries.isEmpty else { throw Failure.empty(rejectedLines: parsed.rejectedLines) }
        return parsed
    }

    static func startsWithWebPage(_ data: Data) -> Bool {
        data.withUnsafeBytes { engf_is_web_page($0.bindMemory(to: UInt8.self).baseAddress, $0.count) }
    }

    struct Body {
        let limit: Int
        private(set) var data = Data()

        init(limit: Int) { self.limit = limit }

        func admit(expectedLength: Int64) throws {
            if expectedLength > Int64(limit) { throw Failure.tooLarge }
        }

        mutating func append(_ chunk: Data) throws {
            guard data.count + chunk.count <= limit else { throw Failure.tooLarge }
            data.append(chunk)
        }
    }

    static func download(_ url: URL, auth: FeedAuth? = nil, validators: Validators? = nil,
                         limit: Int = BlocklistParser.maxBytes, protocolClasses: [AnyClass]? = nil) async throws -> (Data, Validators) {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 60
        config.timeoutIntervalForResource = 300
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.urlCache = nil
        if let protocolClasses { config.protocolClasses = protocolClasses }
        let delegate = Collector(limit: limit, feedHost: url.host())
        let session = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let request = listRequest(url, auth: auth, validators: validators)
        let task = session.dataTask(with: request)
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(continuation)
                task.resume()
            }
        } onCancel: {
            task.cancel()
        }
    }

    private final class Collector: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let lock = NSLock()
        private var body: Body
        private var failure: Error?
        private var continuation: CheckedContinuation<(Data, Validators), Error>?
        private var received = Validators()
        private let feedHost: String?

        init(limit: Int, feedHost: String? = nil) { body = Body(limit: limit); self.feedHost = feedHost }

        func start(_ continuation: CheckedContinuation<(Data, Validators), Error>) { lock.withLock { self.continuation = continuation } }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
            guard request.url?.scheme?.lowercased() == "https" else {
                lock.withLock { failure = Failure.notHTTPS }
                task.cancel()
                return completionHandler(nil)
            }
            if let url = request.url, SafeDestination.leadsInside(url, from: feedHost) {
                lock.withLock { failure = Failure.leadsInside }
                task.cancel()
                return completionHandler(nil)
            }
            var redirected = request
            if request.url?.host() != feedHost {
                redirected.setValue(nil, forHTTPHeaderField: "Authorization")
            }
            completionHandler(redirected)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
            let http = response as? HTTPURLResponse
            let status = http?.statusCode ?? 0
            var failed: Error? = status == 304 ? Failure.notModified : (200..<300).contains(status) && status != 206 ? nil : Failure.http(status)
            if failed == nil, let http {
                let etag = http.value(forHTTPHeaderField: "ETag"), modified = http.value(forHTTPHeaderField: "Last-Modified")
                lock.withLock { received = Validators(etag: etag, lastModified: modified) }
            }
            if failed == nil {
                do { try lock.withLock { try body.admit(expectedLength: response.expectedContentLength) } } catch { failed = error }
            }
            if let failed {
                lock.withLock { failure = failed }
                return completionHandler(.cancel)
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let over = lock.withLock { () -> Bool in
                do { try body.append(chunk); return false } catch { failure = error; return true }
            }
            if over { dataTask.cancel() }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            let (continuation, result) = lock.withLock { () -> (CheckedContinuation<(Data, Validators), Error>?, Result<(Data, Validators), Error>) in
                defer { self.continuation = nil }
                if let failure { return (self.continuation, .failure(failure)) }
                if let error { return (self.continuation, .failure(error)) }
                return (self.continuation, .success((body.data, received)))
            }
            continuation?.resume(with: result)
        }
    }
}
