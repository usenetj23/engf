import Foundation
import Testing
@testable import ENGFCore

@Suite("Shodan refusal message") struct ShodanRefusalTests {
    @Test func repeatsWhatShodanSaidWithoutTheKey() {
        let body = Data(#"{"error":"Requires membership or higher to access (key abc123)"}"#.utf8)
        #expect(ThreatIntelFetcher.shodanRefusal(body, apiKey: "abc123") == "Shodan refused this lookup: Requires membership or higher to access (key …)")
    }

    @Test func fallsBackWhenTheBodyIsNotShodans() {
        #expect(ThreatIntelFetcher.shodanRefusal(Data("<html>".utf8), apiKey: "abc123") == "Shodan refused this lookup (HTTP 403)")
    }
}

@Suite("Shodan InternetDB report") struct InternetDBReportTests {
    @Test func readsPortsNamesAndFlaws() {
        let body = Data(#"{"ip":"203.0.113.7","ports":[443,22],"hostnames":["a.example.com"],"tags":["cloud"],"vulns":["CVE-2017-15906"],"cpes":["cpe:/a:openbsd:openssh"]}"#.utf8)
        let report = ThreatIntelFetcher.internetDBReport(body, ip: "203.0.113.7")
        #expect(report?.ports == [22, 443])
        #expect(report?.vulnerabilities == ["CVE-2017-15906"])
        #expect(report?.isInternetDB == true)
        #expect(ThreatIntelFetcher.internetDBReport(Data("<html>".utf8), ip: "203.0.113.7") == nil)
    }
}
