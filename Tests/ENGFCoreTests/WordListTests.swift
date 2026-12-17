import Testing
@testable import ENGFCore

@Suite("Word and domain lists") struct WordListTests {
    private let hosts = ["api.openai.com", "API.OpenAI.com", "openai.com", "notopenai.com", "x.ai", "max.ai", "eu.aiplatform.googleapis.com", "google.com", "cdn.segment.io",
                         "metadata.example", "www.doubleclick.net", "a.b.cloudfront.net", "cloudfront.net", "r2.dev", "1.2.3.4", "", ".", "com", "xn--bcher-kva.example",
                         "bücher.example", "stats.mixpanel.com", "ANALYTICS.example", "snap", "ads.tiktok.com", "foo.devin.ai", "bedrock-runtime.us-east-1.amazonaws.com"]

    @Test func trackersAndAdvertisers() {
        for host in hosts {
            let lower = host.lowercased()
            #expect(PrivacyScoreEngine.isAdHost(host) == PrivacyScoreEngine.adOrgs.contains { lower.contains($0) }, "\(host)")
            #expect(PrivacyScoreEngine.isTrackingHost(host) == PrivacyScoreEngine.trackingTokens.contains { lower.contains($0) }, "\(host)")
            #expect(SharedInfrastructure.isCloudEdgeHost(host) == SharedInfrastructure.cloudEdgeSuffixes.contains { lower == $0 || lower.hasSuffix("." + $0) }, "\(host)")
        }
    }

    @Test func providersOfAI() {
        for host in hosts + AIWatch.registry.flatMap(\.domains).flatMap({ [$0, "a." + $0, "a" + $0] }) {
            let h = DomainName.normalize(host)
            var expected = h.isEmpty || IPAddress(h) != nil ? nil : AIWatch.registry.first { $0.domains.contains { DomainName.matches(host: h, domain: $0) } }?.id
            if expected == nil, !h.isEmpty, IPAddress(h) == nil, DomainName.baseDomain(of: h) != h { expected = AIWatch.byRegistrableDomain[DomainName.baseDomain(of: h)] }
            #expect(AIWatch.matchKey(host: host) == expected, "\(host)")
        }
    }

    @Test func theLowestNumberOfADomainCounts() {
        let list = DomainList([("example", 5), ("b.example", 3), ("b.example", 9)])
        #expect(list.number(of: "a.b.example") == 3 && list.number(of: "c.example") == 5 && list.number(of: "xexample") == nil)
        #expect(!WordList([]).isIn("a") && !DomainList([String]()).contains("a"))
    }
}
