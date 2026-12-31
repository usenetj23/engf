import Foundation
import Testing
@testable import ENGFCore

struct UrlscanTests {
    private static let answer = Data(#"""
    {"results":[
      {"_id":"0191a3f2-1c2b-7d3e-9f10-2a3b4c5d6e7f",
       "task":{"time":"2026-11-30T10:00:00.000Z","tags":["phishing"],"visibility":"public"},
       "page":{"url":"https://login.example.com/a","title":"Sign in","server":"nginx","ip":"203.0.113.9",
               "asnname":"EXAMPLE-AS","country":"NL"}},
      {"_id":"not an id","task":{"time":"2026-10-01T00:00:00.000Z","tags":["phishing","kit"]},"page":{}}
    ],"total":2,"has_more":false,"search_date_limit_days":30}
    """#.utf8)

    @Test func readsTheLatestScanAndCountsAll() throws {
        let report = try #require(ThreatIntelFetcher.urlscanReport(Self.answer, target: "login.example.com"))
        #expect(report.total == 2 && report.historyDays == 30)
        #expect(report.date == "2026-11-30" && report.title == "Sign in" && report.network == "EXAMPLE-AS")
        #expect(report.tags == ["phishing", "kit"])
        #expect(report.pageURL?.absoluteString == "https://urlscan.io/result/0191a3f2-1c2b-7d3e-9f10-2a3b4c5d6e7f/")
        #expect(!report.summary.contains("Sign in"))
    }

    @Test func noScansIsNotAVerdict() throws {
        let report = try #require(ThreatIntelFetcher.urlscanReport(Data(#"{"results":[],"total":0}"#.utf8), target: "example.com"))
        #expect(report.total == 0 && report.pageURL == nil)
        #expect(ThreatIntelFetcher.urlscanReport(Data("nonsense".utf8), target: "example.com") == nil)
    }

    @Test func onlyPublicNamesAndAddressesMakeAQuery() {
        #expect(ThreatIntelFetcher.urlscanQuery("Login.Example.com.") == #"page.domain:"login.example.com""#)
        #expect(ThreatIntelFetcher.urlscanQuery("8.8.8.8") == #"page.ip:"8.8.8.8""#)
        #expect(ThreatIntelFetcher.urlscanQuery(#"2606:4700::1%" OR page.domain:"x"#) == #"page.ip:"2606:4700::1""#)
        for target in ["192.168.1.1", "printer", "nas.local", #"a.com" OR page.ip:"1"#] {
            #expect(ThreatIntelFetcher.urlscanQuery(target) == nil)
        }
    }
}
