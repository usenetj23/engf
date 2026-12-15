import Testing
@testable import ENGFCore

@Suite("Public resolver presets") struct DNSResolverPresetTests {
    @Test func everyPresetIsAValidHTTPSUpstreamWithAnOperatorAndAWebsite() {
        for preset in DNSResolverPreset.all {
            #expect(DNSUpstream.parse(preset.address) != nil, "\(preset.name) is not a valid upstream")
            #expect(preset.website.scheme == "https" && preset.website.host() != nil)
            #expect(!preset.jurisdiction.isEmpty && !preset.operatorName.isEmpty)
            #expect(!preset.title.contains("\u{2014}") && !preset.title.contains("\u{2013}") && !preset.title.contains("\u{00B7}"))
        }
        #expect(Set(DNSResolverPreset.all.map(\.address)).count == DNSResolverPreset.all.count)
    }

    @Test func theSettingNamesAPresetOnlyWhenItIsExactlyThatOne() {
        #expect(DNSResolverPreset.matching(upstreamSetting: " https://dns.quad9.net/dns-query \n")?.jurisdiction == "Switzerland")
        #expect(DNSResolverPreset.matching(upstreamSetting: "https://dns.quad9.net/dns-query\n1.1.1.1") == nil)
        #expect(DNSResolverPreset.matching(upstreamSetting: "https://dns.example/dns-query") == nil)
    }

    @Test func theBuiltInPresetsAreOffered() {
        for upstream in [DNSUpstream.cloudflare, .cloudflareFamily, .quad9, .google] {
            #expect(DNSResolverPreset.matching(upstreamSetting: upstream.url) != nil, "\(upstream.label ?? "") has no operator entry")
        }
    }
}
