import Foundation
import Testing
@testable import ENGFCore

private let tagged: Set<SecurityAlertKind> = [
    .ownFilesTouched, .launchItem, .remoteLogin, .gatekeeperOverridden, .signatureInvalidated, .secretRead, .secretReadThenConnected, .autostartChanged, .tellingLaunch, .filesEncrypted, .dnsTunnel, .dnsCommand, .dga, .beacon, .suspiciousPort, .protocolMismatch,
                                              .portScan, .outboundScan, .honeyPortProbe, .bruteForce, .arpSpoof, .wifiTwin, .selfIntegrity, .changedWhileClosed]

private func finding(_ kind: SecurityAlertKind, entity: String) -> SecurityAlert {
    SecurityAlert(kind: kind, severity: .warning, message: "Test finding", entity: entity, appNames: ["curl"], occurredAt: Fx.t0)
}

private func objects(_ alerts: [SecurityAlert]) throws -> [[String: Any]] {
    let bundle = try #require(JSONSerialization.jsonObject(with: AlertExport.data(alerts, as: .stix, now: Fx.t0)) as? [String: Any])
    return try #require(bundle["objects"] as? [[String: Any]])
}

private func ecs(_ alert: SecurityAlert) throws -> [String: Any] {
    let line = AlertExport.data([alert], as: .ecs, now: Fx.t0)
    return try #require(JSONSerialization.jsonObject(with: line) as? [String: Any])
}

@Suite("ATT&CK techniques") struct AttackTechniqueTests {
    @Test func everyIDHasTheTechniqueShape() {
        for kind in SecurityAlertKind.allCases {
            for technique in kind.attackTechniques {
                #expect(AttackTechnique.isValidID(technique.id), "\(technique.id)")
                #expect(!technique.name.isEmpty && !technique.tactics.isEmpty)
                #expect(technique.url?.absoluteString.hasPrefix("https://attack.mitre.org/techniques/T") == true)
            }
        }
        #expect(!AttackTechnique.isValidID("T1071.4"))
    }

    @Test func theMappingCoversTheTaggedKindsAndNoOthers() {
        for kind in SecurityAlertKind.allCases {
            #expect(kind.attackTechniques.isEmpty != tagged.contains(kind), "\(kind)")
        }
    }

    @Test func linksPointToTheTechniquePage() {
        #expect(AttackTechnique.dnsProtocol.url?.absoluteString == "https://attack.mitre.org/techniques/T1071/004/")
        #expect(AttackTechnique.protocolTunneling.url?.absoluteString == "https://attack.mitre.org/techniques/T1572/")
        #expect(SecurityAlertKind.dnsTunnel.attackTechniques.map(\.id) == ["T1071.004", "T1572"])
        #expect(AttackTechnique.dnsProtocol.label == "T1071.004 Application Layer Protocol: DNS")
    }

    @Test func stixLinksAnIndicatorToAnAttackPattern() throws {
        let all = try objects([finding(.dnsTunnel, entity: "t.evil.example"), finding(.dga, entity: "xkqzp.example")])
        let patterns = all.filter { $0["type"] as? String == "attack-pattern" }
        #expect(patterns.count == 3)
        let dns = try #require(patterns.first { $0["name"] as? String == "Application Layer Protocol: DNS" })
        let reference = try #require((dns["external_references"] as? [[String: Any]])?.first)
        #expect(reference["source_name"] as? String == "mitre-attack")
        #expect(reference["external_id"] as? String == "T1071.004")
        #expect(reference["url"] as? String == "https://attack.mitre.org/techniques/T1071/004/")
        let relationships = all.filter { $0["type"] as? String == "relationship" }
        #expect(relationships.count == 3)
        let ids = Set(all.compactMap { $0["id"] as? String })
        for relationship in relationships {
            #expect(relationship["relationship_type"] as? String == "indicates")
            #expect(try ids.contains(#require(relationship["source_ref"] as? String)))
            #expect(try ids.contains(#require(relationship["target_ref"] as? String)))
            #expect((relationship["source_ref"] as? String)?.hasPrefix("indicator--") == true)
        }
    }

    @Test func stixOmitsPatternsForUntaggedFindings() throws {
        let all = try objects([finding(.threatHit, entity: "203.0.113.5")])
        #expect(all.map { $0["type"] as? String } == ["indicator"])
    }

    @Test func ecsCarriesTechniqueSubtechniqueAndTactic() throws {
        let threat = try #require(try ecs(finding(.dnsTunnel, entity: "t.evil.example"))["threat"] as? [String: Any])
        #expect(threat["framework"] as? String == "MITRE ATT&CK")
        let technique = try #require(threat["technique"] as? [String: Any])
        #expect(technique["id"] as? [String] == ["T1071", "T1572"])
        #expect(technique["name"] as? [String] == ["Application Layer Protocol", "Protocol Tunneling"])
        let sub = try #require(technique["subtechnique"] as? [String: Any])
        #expect(sub["id"] as? [String] == ["T1071.004"])
        #expect(sub["name"] as? [String] == ["DNS"])
        #expect((threat["tactic"] as? [String: Any])?["name"] as? [String] == ["Command and Control"])
    }

    @Test func ecsOmitsThreatForUntaggedFindings() throws {
        #expect(try ecs(finding(.threatHit, entity: "203.0.113.5"))["threat"] == nil)
    }

    @Test func syslogFormatsCarryTheIDs() {
        let tunnel = finding(.dnsTunnel, entity: "t.evil.example")
        #expect(SyslogFormat.rfc3164.message(tunnel, host: "mac").contains(" attack=T1071.004,T1572 msg="))
        #expect(SyslogFormat.cef.message(tunnel, host: "mac").contains("cs1Label=MitreAttackTechniques cs1=T1071.004,T1572 msg="))
        let plain = finding(.threatHit, entity: "203.0.113.5")
        #expect(!SyslogFormat.rfc3164.message(plain, host: "mac").contains("attack="))
        #expect(!SyslogFormat.cef.message(plain, host: "mac").contains("cs1"))
    }

    @Test func webhookPayloadCarriesTheIDsOnlyWhenThereAreSome() {
        let with = WebhookMessage(title: "t", body: "b", severity: "Critical", entity: "e", occurredAt: Fx.t0, techniques: ["T1110"])
        #expect(with.genericJSON()["attack_techniques"] as? [String] == ["T1110"])
        let without = WebhookMessage(title: "t", body: "b", severity: "Critical", entity: "e", occurredAt: Fx.t0)
        #expect(without.genericJSON()["attack_techniques"] == nil)
    }
}
