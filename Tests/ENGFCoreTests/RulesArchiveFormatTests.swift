import Foundation
import Testing
@testable import ENGFCore

@Suite struct RulesArchiveFormatTests {
    static func id(_ n: Int) -> UUID { UUID(uuidString: String(format: "00000000-0000-4000-8000-%012X", n))! }
    static let when = Date(timeIntervalSince1970: 1_800_000_000)

    static var full: RulesArchive {
        let group = RuleGroup(id: id(1), name: "Mine", color: .teal, sortOrder: 2)
        var rule = Rule(id: id(2), name: "Web", notes: "n", action: .deny,
                        condition: RuleCondition(app: .app(AppRef(name: "curl", path: "/usr/bin/curl", identifyBy: .path)),
                                                 server: .domain("example.com"), port: .range(80, 443), transport: .tcp),
                        createdAt: when, matchCount: 3, lifetime: .until(when.addingTimeInterval(60)), groupID: id(1),
                        sortOrder: 1, isPriority: true, scheduleID: id(7), sectionScheduleID: id(8))
        rule.coversHelpers = true
        let open = Rule(id: id(3), action: .allow, condition: RuleCondition(server: .cidr(CIDR("10.0.0.0/8")!)),
                        createdAt: when, groupID: id(1))
        let separator = RulesArchive.Separator(id: id(4), name: "Top", color: .red, members: [id(2)], groups: [id(1)],
                                               excluded: [id(3)], isBelow: false, isOff: true, automatic: nil,
                                               scheduleID: id(7), keepsAtBottom: true)
        var archive = RulesArchive(exportedAt: when, groups: [group], rules: [rule, open],
                                   appGroups: [AppGroup(id: id(5), name: "Tools")],
                                   hostGroups: [HostGroup(id: id(6), name: "Hosts", entries: ["example.org"])],
                                   portGroups: [PortGroup(id: id(9), name: "Web", entries: ["443"])],
                                   separators: [separator], order: [id(3), id(2)], listNames: [id(10).uuidString: "Ads"],
                                   schedules: [Schedule(id: id(7), name: "Work", weekdays: [2], windows: [.init(start: 540, end: 1020)])])
        archive.appVersion = "0.3.0"
        archive.deletedRules = [.init(id: id(11), at: when)]
        return archive
    }

    @Test func versionFollowsWhatTheFileNeeds() throws {
        func version(_ archive: RulesArchive) throws -> Int { try RulesArchive.decode(archive.encoded()).version }
        let group = RuleGroup(id: Self.id(1), name: "G")
        let plain = Rule(id: Self.id(2), action: .allow, condition: RuleCondition(), createdAt: Self.when, groupID: group.id)
        #expect(try version(RulesArchive(groups: [group], rules: [plain])) == 1)
        #expect(try version(RulesArchive(groups: [group], rules: [plain], order: [])) == 2)
        let off = RulesArchive.Separator(id: Self.id(3), name: "S", color: .blue, members: [], groups: [], excluded: [],
                                         isBelow: true, isOff: true, automatic: "x")
        #expect(try version(RulesArchive(groups: [group], rules: [plain], separators: [off])) == 2)
        var timed = plain
        timed.scheduleID = Self.id(4)
        #expect(try version(RulesArchive(groups: [group], rules: [timed])) == 3)
        #expect(try version(RulesArchive(groups: [group], rules: [plain], appGroups: [AppGroup(name: "A", scheduleID: Self.id(4))])) == 3)
        #expect(RulesArchive(groups: [group], rules: [plain], schedules: []).schedules == nil)
    }

    @Test func encodesTheRecordedBytes() throws {
        let text = String(decoding: try Self.full.encoded(), as: UTF8.self)
        #expect(text == Self.recorded)
    }

    @Test func decodesTheRecordedBytes() throws {
        var expected = Self.full
        expected.rules[0].sectionScheduleID = nil
        expected.version = 3
        #expect(try RulesArchive.decode(Data(Self.recorded.utf8)) == expected)
    }

    @Test func ofARuleThatIsThereTwiceTheStricterCounts() throws {
        let group = RuleGroup(id: Self.id(1), name: "Mine")
        func rule(_ action: RuleAction) -> Rule { Rule(id: Self.id(2), action: action, condition: RuleCondition(server: .host("a.example")), createdAt: Self.when, groupID: group.id) }
        for pair in [[rule(.allow), rule(.deny)], [rule(.deny), rule(.allow)]] {
            #expect(try RulesArchive.decode(RulesArchive(exportedAt: Self.when, groups: [group], rules: pair).encoded()).rules == [rule(.deny)])
        }
    }

    @Test func readsAVersionOneFileWithoutTheLaterKeys() throws {
        let old = """
        {"version":1,"exportedAt":"2027-01-15T08:00:00Z","appGroups":[],
         "groups":[{"id":"\(Self.id(1).uuidString)","name":"G","color":"blue","isEnabled":true,"sortOrder":0}],
         "rules":[{"id":"\(Self.id(2).uuidString)","name":"","notes":"","action":"allow","isEnabled":true,
                   "createdAt":"2027-01-15T08:00:00Z","matchCount":0,"lifetime":{"kind":"forever"},
                   "groupID":"\(Self.id(1).uuidString)","sortOrder":0,
                   "condition":{"app":{"kind":"any"},"server":{"kind":"host","value":"Example.COM"},"port":{"any":{}},
                                "transport":"any"}}]}
        """
        let archive = try RulesArchive.decode(Data(old.utf8))
        #expect(archive.version == 1)
        #expect(archive.hostGroups == nil && archive.portGroups == nil && archive.separators == nil && archive.order == nil)
        #expect(archive.rules.first?.condition.server == .host("example.com"))
    }

    @Test func refusesWhatItCannotUse() {
        #expect(throws: RulesArchive.ImportError.tooLarge) { try RulesArchive.decode(Data(count: RulesArchive.maxBytes + 1)) }
        var newer = Self.recorded
        newer = newer.replacingOccurrences(of: "\"version\" : 3", with: "\"version\" : 5")
        #expect(throws: RulesArchive.ImportError.unsupportedVersion(5)) { try RulesArchive.decode(Data(newer.utf8)) }
        let orphan = Self.recorded.replacingOccurrences(of: "\"groupID\" : \"\(Self.id(1).uuidString)\"",
                                                        with: "\"groupID\" : \"\(Self.id(99).uuidString)\"")
        #expect(throws: RulesArchive.ImportError.invalid("rule “Web” refers to a missing group")) {
            try RulesArchive.decode(Data(orphan.utf8))
        }
        let badHost = Self.recorded.replacingOccurrences(of: "example.com", with: "exa mple.com")
        #expect(throws: RulesArchive.ImportError.invalid("rule “Web”: “exa mple.com” is not a valid domain")) {
            try RulesArchive.decode(Data(badHost.utf8))
        }
        let badPorts = Self.recorded.replacingOccurrences(of: "\"443\"", with: "\"99999\"")
        #expect(throws: RulesArchive.ImportError.invalid("port group “Web” has too many or unreadable entries")) {
            try RulesArchive.decode(Data(badPorts.utf8))
        }
        #expect(throws: (any Error).self) { try RulesArchive.decode(Data("{}".utf8)) }
    }

    @Test func validatorReportsEveryProblem() {
        let group = Self.id(1)
        func issues(_ action: RuleAction, _ condition: RuleCondition, scheduled: RuleAction? = nil) -> [String] {
            RuleValidator.validate(Rule(action: action, condition: condition, groupID: group, scheduledAction: scheduled))
        }
        #expect(issues(.allow, RuleCondition(server: .host("a b"))) == ["“a b” is not a valid host name"])
        #expect(issues(.allow, RuleCondition(server: .regex("("))).first?.hasPrefix("“(” is not a valid regular expression") == true)
        #expect(issues(.allow, RuleCondition(server: .unsupported(kind: "x", value: nil)))
                == ["this version of eNGF does not know the server kind “x”"])
        #expect(issues(.pass, RuleCondition()) == ["a rule that only continues needs something to do"])
        #expect(issues(.allow, RuleCondition(), scheduled: .pass)
                == ["a rule cannot switch to or from only continuing on a schedule"])
        #expect(issues(.allow, RuleCondition(port: .range(9, 1))) == ["port range 9 to 1 is reversed"])
        #expect(issues(.allow, RuleCondition(port: .single(0))) == ["port 0 is not valid"])
        #expect(issues(.allow, RuleCondition(server: .any, port: .single(1))).isEmpty)
    }

    @Test func blocklistParserKeepsItsCounts() {
        let text = """
        ! adblock header
        [Adblock Plus 2.0]
        # comment
        ads.example
        ads.example
        *.track.example # trailing
        ||block.example^
        ||opts.example^$third-party
        0.0.0.0 one.example two.example localhost
        127.0.0.1 localhost
        0.0.0.0 bad_name! three.example
        example.com##.banner
        10.0.0.0/8
        two words
        """
        let result = BlocklistParser.parse(text)
        #expect(result.entries.map(\.value) == ["ads.example", "*.track.example", "*.block.example", "one.example",
                                                "two.example", "three.example", "10.0.0.0/8"])
        #expect(result.rejectedLines == 4 && result.duplicates == 1 && !result.isOverLimit)
        let limited = BlocklistParser.parse("a.example\nb.example\na.example\nc.example", maxEntries: 2)
        #expect(limited.entries.map(\.value) == ["a.example", "b.example"])
        #expect(limited.isOverLimit && limited.duplicates == 1)
        let csv = BlocklistParser.parse("id,x,y,domain\n1,a,b,evil.example\n2,a,b,\"quoted.example\"\n3,a\n4,a,b,#c\n5,a,b,word\n6,a,b,evil.example\n7,a,b,",
                                        csvColumn: 3)
        #expect(csv.entries.map(\.value) == ["evil.example", "quoted.example"])
        #expect(csv.rejectedLines == 3 && csv.duplicates == 1)
    }

    static let recorded = ##"""
    {
      "appGroups" : [
        {
          "id" : "00000000-0000-4000-8000-000000000005",
          "members" : [
    
          ],
          "name" : "Tools"
        }
      ],
      "appVersion" : "0.3.0",
      "deletedRules" : [
        {
          "at" : "2027-01-15T08:00:00Z",
          "id" : "00000000-0000-4000-8000-00000000000B"
        }
      ],
      "exportedAt" : "2027-01-15T08:00:00Z",
      "groups" : [
        {
          "color" : "teal",
          "id" : "00000000-0000-4000-8000-000000000001",
          "isEnabled" : true,
          "name" : "Mine",
          "sortOrder" : 2
        }
      ],
      "hostGroups" : [
        {
          "entries" : [
            "example.org"
          ],
          "id" : "00000000-0000-4000-8000-000000000006",
          "kind" : "group",
          "name" : "Hosts"
        }
      ],
      "listNames" : {
        "00000000-0000-4000-8000-00000000000A" : "Ads"
      },
      "order" : [
        "00000000-0000-4000-8000-000000000003",
        "00000000-0000-4000-8000-000000000002"
      ],
      "portGroups" : [
        {
          "entries" : [
            "443"
          ],
          "id" : "00000000-0000-4000-8000-000000000009",
          "name" : "Web"
        }
      ],
      "rules" : [
        {
          "action" : "deny",
          "condition" : {
            "app" : {
              "app" : {
                "identifyBy" : "path",
                "letter" : "C",
                "name" : "curl",
                "path" : "\/usr\/bin\/curl",
                "tileHex" : "#8E8E93"
              },
              "kind" : "app"
            },
            "direction" : "outgoing",
            "geo" : {
              "any" : {
    
              }
            },
            "interface" : {
              "kind" : "any"
            },
            "port" : {
              "range" : {
                "_0" : 80,
                "_1" : 443
              }
            },
            "server" : {
              "kind" : "domain",
              "value" : "example.com"
            },
            "transport" : "tcp",
            "verifiedOnly" : false
          },
          "coversHelpers" : true,
          "createdAt" : "2027-01-15T08:00:00Z",
          "groupID" : "00000000-0000-4000-8000-000000000001",
          "id" : "00000000-0000-4000-8000-000000000002",
          "isEnabled" : true,
          "isPriority" : true,
          "isUnapproved" : false,
          "lifetime" : {
            "date" : "2027-01-15T08:01:00Z",
            "kind" : "until"
          },
          "matchCount" : 3,
          "name" : "Web",
          "notes" : "n",
          "scheduleID" : "00000000-0000-4000-8000-000000000007",
          "sectionScheduleID" : "00000000-0000-4000-8000-000000000008",
          "sortOrder" : 1
        },
        {
          "action" : "allow",
          "condition" : {
            "app" : {
              "kind" : "any"
            },
            "direction" : "outgoing",
            "geo" : {
              "any" : {
    
              }
            },
            "interface" : {
              "kind" : "any"
            },
            "port" : {
              "any" : {
    
              }
            },
            "server" : {
              "kind" : "cidr",
              "value" : "10.0.0.0\/8"
            },
            "transport" : "any",
            "verifiedOnly" : false
          },
          "createdAt" : "2027-01-15T08:00:00Z",
          "groupID" : "00000000-0000-4000-8000-000000000001",
          "id" : "00000000-0000-4000-8000-000000000003",
          "isEnabled" : true,
          "isPriority" : false,
          "isUnapproved" : false,
          "lifetime" : {
            "kind" : "forever"
          },
          "matchCount" : 0,
          "name" : "",
          "notes" : "",
          "sortOrder" : 0
        }
      ],
      "schedules" : [
        {
          "id" : "00000000-0000-4000-8000-000000000007",
          "name" : "Work",
          "weekdays" : [
            2
          ],
          "windows" : [
            {
              "end" : 1020,
              "start" : 540
            }
          ]
        }
      ],
      "separators" : [
        {
          "color" : "red",
          "excluded" : [
            "00000000-0000-4000-8000-000000000003"
          ],
          "groups" : [
            "00000000-0000-4000-8000-000000000001"
          ],
          "id" : "00000000-0000-4000-8000-000000000004",
          "isBelow" : false,
          "isOff" : true,
          "keepsAtBottom" : true,
          "members" : [
            "00000000-0000-4000-8000-000000000002"
          ],
          "name" : "Top",
          "scheduleID" : "00000000-0000-4000-8000-000000000007"
        }
      ],
      "version" : 3
    }
    """##

    @Test func anUnreadableFileNamesTheField() {
        #expect { try RulesArchive.decode(Data(#"{"version":1,"exportedAt":"2026-01-01T00:00:00Z","groups":7,"rules":[]}"#.utf8)) } throws: { error in
            error.localizedDescription.contains("groups")
        }
    }
}
