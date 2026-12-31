import ENGFRust
import Foundation

public struct NVDProduct: Sendable, Hashable, Codable, Identifiable {
    public var vendor: String
    public var product: String

    public init(vendor: String, product: String) { (self.vendor, self.product) = (vendor, product) }

    public var id: String { "\(vendor):\(product)" }
    public var title: String {
        func plain(_ text: String) -> String { text.replacingOccurrences(of: "\\", with: "").replacingOccurrences(of: "_", with: " ") }
        return tr("\(plain(product)), by \(plain(vendor))")
    }
}

public struct NVDCandidates: Sendable, Hashable {
    public var all: [NVDProduct] = []
    public var sure: NVDProduct?

    public init(all: [NVDProduct] = [], sure: NVDProduct? = nil) { (self.all, self.sure) = (all, sure) }

    init?(_ answer: Data, name: String, bundleID: String?) {
        let name = Array(name.utf8), bundle = Array((bundleID ?? "").utf8)
        var reader = WireReader(answer.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled { engf_nvd_products(bytes.baseAddress, bytes.count, name, name.count, bundle, bundle.count, $0, $1) }
        })
        guard let found = reader.list({ reader -> (NVDProduct, Bool)? in
            guard let isSure = reader.flag(), let vendor = reader.text(), let product = reader.text() else { return nil }
            return (NVDProduct(vendor: vendor, product: product), isSure)
        }) else { return nil }
        self.init(all: found.map(\.0), sure: found.first(where: \.1)?.0)
    }
}

struct NVDPage {
    var total: Int
    var listed: Int
    var flaws: [FlawReport.Flaw]

    init?(_ answer: Data, product: NVDProduct, version: String) {
        let vendor = Array(product.vendor.utf8), name = Array(product.product.utf8), version = Array(version.utf8)
        var reader = WireReader(answer.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            return WireReader.filled(room: 1 << 20) {
                engf_nvd_page(bytes.baseAddress, bytes.count, vendor, vendor.count, name, name.count, version, version.count, $0, $1)
            }
        })
        guard let total = reader.number(UInt32.self), let listed = reader.number(UInt32.self), let flaws = reader.list(FlawReport.Flaw.init) else { return nil }
        (self.total, self.listed, self.flaws) = (Int(total), Int(listed), flaws)
    }
}

extension ThreatIntelFetcher {
    static let nvdAddress = "https://services.nvd.nist.gov/rest/json/"
    static let nvdPage = 2_000, nvdMaximumPages = 3, nvdMaximumBytes = 96 << 20
    static let nvdPause: TimeInterval = 30

    public func nvdCandidates(name: String, bundleID: String?) async throws -> NVDCandidates {
        let words = String(name.prefix(80))
        let answer = try await nvd("cpes/2.0", [("keywordSearch", words), ("resultsPerPage", "10000")])
        guard let found = await Self.read({ NVDCandidates(answer, name: words, bundleID: bundleID) }) else { throw Self.nvdUnreadable }
        return found
    }

    public func nvdFlaws(of product: NVDProduct, version: String) async throws -> (flaws: [FlawReport.Flaw], isPart: Bool) {
        let parts = version.split(separator: "p", maxSplits: 1), hasUpdate = product.product == "openssh" && parts.count == 2
        let named = hasUpdate ? "\(parts[0]):p\(parts[1])" : "\(version):*"
        var flaws: [FlawReport.Flaw] = [], start = 0, total = 0
        for _ in 0..<Self.nvdMaximumPages {
            let answer = try await nvd("cves/2.0", [("cpeName", "cpe:2.3:a:\(product.vendor):\(product.product):\(named):*:*:*:*:*:*"),
                                                    ("isVulnerable", nil), ("resultsPerPage", String(Self.nvdPage)), ("startIndex", String(start))])
            guard let page = await Self.read({ NVDPage(answer, product: product, version: version) }) else { throw Self.nvdUnreadable }
            flaws += page.flaws
            (start, total) = (start + page.listed, page.total)
            if page.listed == 0 || start >= total { break }
        }
        return (flaws, start < total)
    }

    private static var nvdUnreadable: VirusTotalFailure { VirusTotalFailure(message: tr("NVD sent an answer eNGF could not read")) }

    @concurrent static func read<Value: Sendable>(_ work: @Sendable () -> Value?) async -> Value? { work() }

    private func nvd(_ path: String, _ query: [(String, String?)]) async throws -> Data {
        guard var address = URLComponents(string: Self.nvdAddress + path) else { throw Self.nvdUnreadable }
        address.queryItems = query.map { URLQueryItem(name: $0.0, value: $0.1) }
        address.percentEncodedQuery = address.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        guard let url = address.url else { throw Self.nvdUnreadable }
        let request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 45)
        let (data, response) = try await session.data(for: request, delegate: AlertExplainer.NoRedirects())
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        if status == 403 || status == 429 { throw VirusTotalFailure(message: tr("NVD takes no more questions for now"), retryAfter: Self.nvdPause) }
        guard status == 200 else { throw VirusTotalFailure(message: tr("NVD could not answer (HTTP \(String(status)))")) }
        guard data.count <= Self.nvdMaximumBytes else { throw Self.nvdUnreadable }
        return data
    }
}
