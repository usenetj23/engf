import Foundation
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor struct ShortRuleTests {
    private let curl = AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)
    private let python = AppRef(name: "python3", path: "/usr/local/Cellar/python/3.12.1/bin/python3", identifyBy: .path)
    private let safari = AppRef(name: "Safari", bundleID: "com.apple.Safari", path: "/Applications/Safari.app/Safari")
    private let group = RuleGroup(name: "Work")
    private let apps = AppGroup(name: "Browsers", members: [])
    private let tagged = AppGroup(name: "Tools", members: [], tags: ["work apps", #"say "hi""#])
    private let hosts = HostGroup(name: "Bad", entries: [], kind: .group)
    private let ports = PortGroup(name: "Mail", entries: ["25"])
    private let hours = Schedule(name: "Nights", weekdays: [], windows: [])
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    private var context: ShortRuleContext {
        let programs = ["curl": curl, "python": python, "safari": safari]
        return ShortRuleContext(application: { programs[$0] }, script: { ScriptRef(path: $0, sha256: "ab") },
                                codeHash: { _ in "hash" }, appGroups: [apps, tagged], hostGroups: [hosts], portGroups: [ports],
                                schedules: [hours], groups: [group], thisMac: "this", userID: 501, now: now)
    }

    private func rule(_ json: String) throws -> Rule {
        let object = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
        return try context.rule(from: object ?? [:])
    }

    @Test func theSmallestRuleIsTheEditorsNewRule() throws {
        let made = try rule(#"{"action":"deny"}"#)
        #expect(made.condition == RuleCondition() && made.action == .deny && made.lifetime == .forever && made.isEnabled)
    }

    @Test func aDeveloperRuleNamesATeamAndNothingElseAboutTheProgram() throws {
        let made = try rule(#"{"action":"deny","developer":"ABCDE12345"}"#)
        #expect(made.condition.app == .developer(DeveloperRef(teamID: "ABCDE12345", name: "ABCDE12345")))
        for wrong in [#"{"action":"deny","developer":"Example"}"#, #"{"action":"deny","developer":"ABCDE12345","app":"curl"}"#,
                      #"{"action":"deny","developer":"ABCDE12345","includeHelpers":true}"#] {
            #expect(throws: (any Error).self) { _ = try rule(wrong) }
        }
    }

    @Test func everyApplicationFieldArrives() throws {
        let made = try rule(#"""
        {"action":"allow","app":"python","script":"/tmp/a.py","anyVersion":false,"allowUpdates":true,
         "includeHelpers":true,"runBy":"system","startedBy":"curl","throughOthers":true}
        """#)
        guard case .app(let ref) = made.condition.app else { Issue.record("no app"); return }
        #expect(ref.pinnedHash == nil && made.coversHelpers == true && made.condition.owner == .system)
        #expect(made.condition.script?.path == "/tmp/a.py" && made.condition.via?.pinnedHash == "hash" && made.condition.viaAnyDepth == true)
        #expect(throws: (any Error).self) { try rule(#"{"action":"allow","throughOthers":true}"#) }
        let pinned = try rule(#"{"action":"deny","app":"safari","identifyBy":"path","runBy":502}"#)
        guard case .app(let byPath) = pinned.condition.app else { Issue.record("no app"); return }
        #expect(byPath.identifyBy == .path && byPath.pinnedHash == "hash" && pinned.condition.owner == .user(502))
        #expect(try rule(#"{"action":"deny","appGroup":"Browsers","verifiedDevelopersOnly":true}"#).condition
            .app == .group(apps.id))
        #expect(try rule(#"{"action":"deny","appleServices":true}"#).condition.app == .appleServices)
    }

    @Test func aTagIsReadAsTheEngineComparesIt() throws {
        #expect(try rule(#"{"action":"deny","tag":"work apps"}"#).condition.app == .tag("work apps"))
        #expect(try rule(#"{"action":"deny","tag":"  Work   APPS "}"#).condition.app == .tag("work apps"))
        #expect(try rule(#"{"action":"deny","tag":"say \"hi\""}"#).condition.app == .tag(#"say "hi""#))
        #expect(try rule(#"{"action":"allow","tag":"work apps","includeHelpers":true}"#).coversHelpers == true)
    }

    @Test(arguments: [
        #"{"action":"allow","tag":""}"#, #"{"action":"allow","tag":"   "}"#, #"{"action":"allow","tag":"nobody"}"#,
        #"{"action":"allow","tag":5}"#, #"{"action":"allow","tag":["work apps"]}"#,
        #"{"action":"allow","tag":"work apps","appGroup":"Browsers"}"#,
        #"{"action":"allow","tag":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
    ]) func aBadTagIsRefused(text: String) {
        #expect(throws: RulePaste.Failure.self) { try rule(text) }
    }

    @Test func everyConnectionAndLocationFieldArrives() throws {
        let made = try rule(#"""
        {"action":"allow","direction":"both","hostGroup":"Bad","portGroup":"Mail","protocol":"udp","vpn":"exempt",
         "interface":"wifi","countries":["pl","DE"]}
        """#)
        let c = made.condition
        #expect(c.direction == .both && c.server == .group(hosts.id) && c.port == .group(ports.id) && c.transport == .udp)
        #expect(made.vpn == .exempt && c.interface == .kind(.wifi) && c.geo == .countries(["DE", "PL"]))
        let other = try rule(#"{"action":"deny","address":"10.0.0.0/8","port":"1-9","interfaceName":"en0","exceptCountries":["PL"],"vpn":"required"}"#)
        #expect(other.condition.port == .range(1, 9) && other.condition.interface == .named("en0"))
        #expect(other.condition.geo == .except(["PL"]) && other.vpn == .required)
    }

    @Test func everyActionAndDetailFieldArrives() throws {
        let made = try rule(#"""
        {"action":"ask","blockUnlessAllowed":true,"lifetime":"1h","schedule":"Nights","duringSchedule":"deny",
         "priority":true,"enabled":false,"group":"Work","onlyThisMac":true,"name":"N","notes":"T","notify":true,
         "capture":true,"addServerTo":"Bad","addApplicationTo":"Browsers"}
        """#)
        #expect(made.blocksUnlessAllowed == true && made.lifetime == .until(now.addingTimeInterval(3600)))
        #expect(made.scheduleID == hours.id && made.scheduledAction == .deny && made.isPriority && !made.isEnabled)
        #expect(made.groupID == group.id && made.machineID == "this" && made.name == "N" && made.notes == "T")
        #expect(made.extras == RuleExtras(hostGroupID: hosts.id, appGroupID: apps.id, capture: true, alert: true))
        #expect(try rule(#"{"action":"continue","notify":true}"#).action == .pass)
        #expect(try rule(#"{"action":"deny","until":"2030-01-31 18:00"}"#).lifetime != .forever)
    }

    @Test(arguments: [
        #"{"action":"allow","domian":"example.com"}"#,
        #"{"domain":"example.com"}"#,
        #"{"action":"allow","app":"nowhere"}"#,
        #"{"action":"allow","domain":"a.com","host":"b.com"}"#,
        #"{"action":"allow","domain":"1.2.3.4"}"#,
        #"{"action":"allow","port":0}"#,
        #"{"action":"allow","port":true}"#,
        #"{"action":"allow","port":"90-80"}"#,
        #"{"action":"allow","enabled":1}"#,
        #"{"action":"allow","protocol":"sctp"}"#,
        #"{"action":"continue"}"#,
        #"{"action":"allow","lifetime":"untilQuit"}"#,
        #"{"action":"allow","until":"2001-01-01 00:00"}"#,
        #"{"action":"allow","blockUnlessAllowed":true}"#,
        #"{"action":"allow","duringSchedule":"deny"}"#,
        #"{"action":"deny","vpn":"exempt"}"#,
        #"{"action":"allow","includeHelpers":true}"#,
        #"{"action":"allow","app":"curl","verifiedDevelopersOnly":true}"#,
        #"{"action":"allow","app":"curl","identifyBy":"signature"}"#,
        #"{"action":"allow","app":"curl","anyVersion":true}"#,
        #"{"action":"allow","app":"curl","script":"/tmp/a.sh"}"#,
        #"{"action":"allow","identifyBy":"path"}"#,
        #"{"action":"allow","countries":["XX"]}"#,
        #"{"action":"allow","countries":[]}"#,
        #"{"action":"allow","group":"Nope"}"#,
    ]) func whatTheEditorWouldNotSaveIsRefused(text: String) {
        #expect(throws: RulePaste.Failure.self) { try rule(text) }
    }
}
