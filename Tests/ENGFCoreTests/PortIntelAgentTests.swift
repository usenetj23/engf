import Testing
@testable import ENGFCore

@Suite("Port lookup client name") struct PortIntelAgentTests {
    @Test func namesTheProjectWhenTheBuildHasAnIssuesPage() {
        #expect(SANSPorts.userAgent(projectURL: "https://github.com/example/engf/issues")
                == "eNGF port lookup (+https://github.com/example/engf/issues)")
    }

    @Test func staysPlainWithoutAUsableAddress() {
        for value in [nil, "", "$(ENGF_ISSUES_URL)", "http://example.com/issues", "mailto:someone@example.com"] {
            #expect(SANSPorts.userAgent(projectURL: value) == "eNGF port lookup")
        }
    }
}
