import Foundation
import Testing
@testable import ENGFCore

@Suite("Service catalog") struct ServiceCatalogTests {
    @Test func everyNameIsAValidDomainAndBelongsToOneService() {
        var owner: [String: String] = [:]
        for service in ServiceCatalog.all {
            #expect(!service.domains.isEmpty || !service.hosts.isEmpty, "\(service.name)")
            for name in service.domains + service.hosts {
                #expect(DomainName.isValid(name) && name.contains(".") && name == DomainName.normalize(name), "\(name)")
                #expect(owner[name] == nil, "\(name) is in \(owner[name] ?? "") and \(service.name)")
                owner[name] = service.name
            }
        }
        #expect(Set(ServiceCatalog.all.map(\.id)).count == ServiceCatalog.all.count)
    }

    @Test func rulesDenyOutgoingAndKeepTheirIdentifiers() throws {
        let service = try #require(ServiceCatalog.service("anydesk"))
        let app = AppRef(name: "AnyDesk", bundleID: "com.philandro.anydesk", teamID: "T", path: "/Applications/AnyDesk.app")
        let first = ServiceCatalog.rules(for: service, apps: [app], createdAt: Date())
        let again = ServiceCatalog.rules(for: service, apps: [app], createdAt: Date().addingTimeInterval(60))
        #expect(first.map(\.id) == again.map(\.id))
        #expect(Set(first.map(\.id)).count == first.count && first.count == service.domains.count + service.hosts.count + 1)
        #expect(first.allSatisfy { $0.action == .deny && $0.condition.direction == .outgoing && $0.groupID == ServiceCatalog.groupID })
        #expect(Set(first.map(\.id)).isSubset(of: ServiceCatalog.ruleIDs(for: service)), "removal finds the app rules too")
    }

    @Test func telemetryOnSharedServersIsBlockedOnlyForItsDeveloper() throws {
        let service = try #require(ServiceCatalog.service("telemetry-docker"))
        let mine = RuleGroup(name: "Mine")
        func app(_ name: String, team: String) -> AppIdentity {
            AppIdentity(name: name, bundleID: "com.example.\(name)", path: "/Applications/\(name).app", signing: CodeSigning(kind: .developerID, teamID: team))
        }
        let docker = app("Docker", team: "9BNSXJN65R"), other = app("Other", team: "ABCDE12345")
        let allow = [docker, other].map { Rule(action: .allow, condition: RuleCondition(app: .app($0.ref()), server: .any), groupID: mine.id) }
        let engine = RuleEngine(RuleEngine.Configuration(rules: allow + ServiceCatalog.rules(for: service, apps: [], createdAt: Date()),
                                                         groups: [mine, ServiceCatalog.group(sortOrder: 1)]))
        func action(_ app: AppIdentity, _ host: String) -> RuleAction {
            engine.evaluate(ConnectionRequest(app: app, host: host, ip: "192.0.2.1", port: 443)).action
        }
        #expect(action(docker, "api.segment.io") == .deny && action(docker, "registry-1.docker.io") == .allow)
        #expect(action(other, "api.segment.io") == .allow)
    }

    @Test func telemetryLeavesTheAppsWorking() {
        let needed = ["login.microsoftonline.com", "officecdn.microsoft.com", "ols.officeapps.live.com", "update.code.visualstudio.com",
                      "ims-na1.adobelogin.com", "sstats.adobe.com", "slack.com", "wss-primary.slack.com", "aus5.mozilla.org", "hub.docker.com",
                      "claude.ai", "api.anthropic.com", "api.githubcopilot.com", "github.com", "formulae.brew.sh",
                      "clients4.google.com", "clients2.google.com", "clientservices.googleapis.com", "safebrowsing.googleapis.com",
                      "update.googleapis.com", "api.smoot.apple.com", "variations.brave.com", "firefox.settings.services.mozilla.com"]
        let telemetry = ServiceCatalog.all.filter { $0.category == .telemetry }
        #expect(telemetry.count >= 8)
        for host in needed {
            #expect(!telemetry.contains { $0.hosts.contains(host) || $0.domains.contains { host == $0 || host.hasSuffix(".\($0)") } }, "\(host)")
        }
        #expect(telemetry.filter { $0.hosts.contains("play.googleapis.com") }.allSatisfy { $0.developer != nil })
        #expect(telemetry.compactMap(\.developer).allSatisfy { DeveloperRef.isTeamID($0.teamID) })
    }

    @Test func aServiceBlockBeatsAnAllowEverythingRuleForOneApp() throws {
        let service = try #require(ServiceCatalog.service("facebook"))
        let browser = AppIdentity(name: "Zen", bundleID: "app.zen-browser.zen", path: "/Applications/Zen.app",
                                  signing: CodeSigning(kind: .developerID, teamID: "T"))
        let userGroup = RuleGroup(name: "Mine")
        let allowAll = Rule(action: .allow, condition: RuleCondition(app: .app(browser.ref()), server: .any), groupID: userGroup.id)
        let configuration = RuleEngine.Configuration(
            rules: [allowAll] + ServiceCatalog.rules(for: service, apps: [], createdAt: Date()),
            groups: [userGroup, ServiceCatalog.group(sortOrder: 1)])
        let request = ConnectionRequest(app: browser, host: "www.facebook.com", ip: "192.0.2.1", port: 443)
        let verdict = RuleEngine(configuration).evaluate(request)
        #expect(verdict.action == .deny)
    }
}
