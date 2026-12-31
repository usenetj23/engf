import Foundation

enum MacBenchmarkReaders {
    typealias Reader = @Sendable (MacBenchmarkContext, String?) -> MacBenchmarkOutcome

    static let launchctl = "/bin/launchctl"
    static let pmset = "/usr/bin/pmset"
    static let pwpolicy = "/usr/bin/pwpolicy"
    static let security = "/usr/bin/security"
    static let dscl = "/usr/bin/dscl"
    static let nvram = "/usr/sbin/nvram"
    static let mount = "/sbin/mount"
    static let diskutil = "/usr/sbin/diskutil"

    static let launchdJobs: Set<String> = ["com.apple.timed", "com.apple.auditd"]
    static let systemWideRights = ["system.preferences", "system.preferences.energysaver", "system.preferences.network",
                                   "system.preferences.printing", "system.preferences.sharing", "system.preferences.softwareupdate",
                                   "system.preferences.startupdisk", "system.preferences.timemachine"]

    static let all: [String: Reader] = [
        "softwareUpdateCurrent": softwareUpdateCurrent,
        "firewallOn": { context, _ in state(context.settings.firewall, on: .pass) },
        "stealthModeOn": { context, _ in state(context.settings.stealthMode, on: .pass) },
        "airDropOff": { context, _ in state(context.settings.airDrop, on: .fail) },
        "printerSharingOff": { context, _ in state(context.settings.printerSharing, on: .fail) },
        "internetSharingOff": { context, _ in state(context.settings.internetSharing, on: .fail) },
        "mediaSharingOff": { context, _ in state(context.settings.mediaSharing, on: .fail) },
        "remoteManagementOff": remoteManagementOff,
        "timeServerSet": { context, _ in MacBenchmarkAnswer(.timeServer, context.text(atPath: "/etc/ntp.conf") ?? "").outcome },
        "launchdJobLoaded": launchdJobLoaded,
        "timeMachineEncrypted": timeMachineEncrypted,
        "locationServicesOn": { context, _ in
            context.sources.locationServicesEnabled.map { MacBenchmarkOutcome($0 ? .pass : .fail, $0 ? tr("On") : tr("Off")) } ?? MacBenchmarkOutcome(.notReadable)
        },
        "systemWideSettingsNeedAdmin": systemWideSettingsNeedAdmin,
        "hotCornersSecure": hotCornersSecure,
        "sleepOnBattery": { context, _ in context.ask(.sleepOnBattery, pmset, ["-g", "custom"]).outcome },
        "powerSettingOff": powerSettingOff,
        "screenLockDelay": { context, seconds in
            context.ask(.screenLockDelay, MacSettingsReader.sysadminctl, ["-screenLock", "status"], mergingStandardError: true, limit: number(seconds) ?? 5).outcome
        },
        "passwordHintsRemoved": { context, _ in context.ask(.passwordHints, dscl, [".", "-list", "/Users", "hint"]).outcome },
        "securityAuditingOn": securityAuditingOn,
        "installLogRetention": { context, days in
            MacBenchmarkAnswer(.installLog, context.text(atPath: "/etc/asl/com.apple.install") ?? "", limit: number(days) ?? 365).outcome
        },
        "auditFilesProtected": auditFilesProtected,
        "homeFoldersPrivate": homeFoldersPrivate,
        "fileIntegrityOn": { context, _ in context.ask(.fileIntegrity, nvram, ["boot-args"], mergingStandardError: true).outcome },
        "systemVolumeSealed": { context, _ in context.ask(.systemVolume, mount, []).outcome },
        "applicationsNotWorldWritable": applicationsNotWorldWritable,
        "passwordPolicy": passwordPolicy,
        "internalVolumesEncrypted": { context, _ in volumesEncrypted(context, isInternal: true) },
        "externalVolumesEncrypted": { context, _ in volumesEncrypted(context, isInternal: false) },
        "rootDisabled": { context, _ in
            context.ask(.rootDisabled, dscl, ["/Local/Default", "read", "/Users/root", "AuthenticationAuthority"], mergingStandardError: true).outcome
        },
        "sessionUnlockOwnerOnly": sessionUnlockOwnerOnly,
    ]

    static func read(_ name: String, argument: String?, context: MacBenchmarkContext) -> MacBenchmarkOutcome {
        guard let reader = all[name] else { return MacBenchmarkOutcome(.notReadable) }
        return reader(context, argument)
    }

    static func state(_ setting: MacSettingState, on: MacBenchmarkState) -> MacBenchmarkOutcome {
        switch setting {
        case .on: MacBenchmarkOutcome(on, tr("On"))
        case .off: MacBenchmarkOutcome(on == .pass ? .fail : .pass, tr("Off"))
        case .unknown: MacBenchmarkOutcome(.notReadable)
        }
    }

    static func number(_ text: String?) -> Int? { text.flatMap { Int($0.trimmingCharacters(in: .whitespaces)) } }


    static let softwareUpdatePlist = "/Library/Preferences/com.apple.SoftwareUpdate.plist"

    static func softwareUpdateCurrent(_ context: MacBenchmarkContext, _ argument: String?) -> MacBenchmarkOutcome {
        let days = number(argument) ?? 30
        guard let last = context.plist(atPath: softwareUpdatePlist)?["LastFullSuccessfulDate"] as? Date else {
            return MacBenchmarkOutcome(.fail, tr("No completed update check recorded"))
        }
        let age = Int(context.sources.now.timeIntervalSince(last) / 86_400)
        return MacBenchmarkOutcome(age <= days ? .pass : .fail, age == 0 ? tr("Checked and installed today") : tr("Last checked and installed \(age) days ago"))
    }

    static func launchdJobLoaded(_ context: MacBenchmarkContext, _ label: String?) -> MacBenchmarkOutcome {
        guard let label, launchdJobs.contains(label) else { return MacBenchmarkOutcome(.notReadable) }
        return context.ask(.job, launchctl, ["print", "system/\(label)"]).outcome
    }


    static func remoteManagementOff(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        if context.sources.file(atPath: MacSettingsReader.remoteManagementPath) == .missing { return MacBenchmarkOutcome(.pass, tr("Off")) }
        return state(context.settings.remoteManagement, on: .fail)
    }

    static func timeMachineEncrypted(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let path = "/Library/Preferences/com.apple.TimeMachine.plist"
        switch context.sources.file(atPath: path) {
        case .missing: return MacBenchmarkOutcome(.pass, tr("No backup disk"))
        case .unreadable: return MacBenchmarkOutcome(.notReadable)
        case .data: break
        }
        guard let plist = context.plist(atPath: path) else { return MacBenchmarkOutcome(.notReadable) }
        let destinations = plist["Destinations"] as? [[String: Any]] ?? []
        let unencrypted = destinations.count { $0["NotEncrypted"] != nil }
        if destinations.isEmpty { return MacBenchmarkOutcome(.pass, tr("No backup disk")) }
        return MacBenchmarkOutcome(unencrypted == 0 ? .pass : .fail,
                                   unencrypted == 0 ? tr("All \(destinations.count) backup disks encrypted") : tr("\(unencrypted) of \(destinations.count) backup disks not encrypted"))
    }


    static func right(_ name: String, _ context: MacBenchmarkContext) -> [String: Any]? {
        guard name.range(of: #"^[a-z][a-z0-9.-]*$"#, options: .regularExpression) != nil else { return nil }
        let result = context.run(security, ["-q", "authorizationdb", "read", name])
        guard result.exitCode == 0, let start = result.stdout.range(of: "<?xml") else { return nil }
        return (try? PropertyListSerialization.propertyList(from: Data(result.stdout[start.lowerBound...].utf8), format: nil)) as? [String: Any]
    }

    static func systemWideSettingsNeedAdmin(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        var open = 0
        for name in systemWideRights {
            guard let rule = right(name, context) else { return MacBenchmarkOutcome(.notReadable) }
            let secure = rule["shared"] as? Bool == false && rule["group"] as? String == "admin"
                && rule["authenticate-user"] as? Bool == true && rule["session-owner"] as? Bool == false
            if !secure { open += 1 }
        }
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? tr("Required for all \(systemWideRights.count)") : tr("Not required for \(open) of \(systemWideRights.count)"))
    }

    static func sessionUnlockOwnerOnly(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let wanted = "authenticate-session-owner"
        guard let screensaver = right("system.login.screensaver", context) else { return MacBenchmarkOutcome(.notReadable) }
        let rules = screensaver["rule"] as? [String] ?? []
        if rules.first == wanted { return MacBenchmarkOutcome(.pass, tr("Owner only")) }
        guard let name = rules.first, let inner = right(name, context) else { return MacBenchmarkOutcome(.fail, tr("Administrators may unlock")) }
        let owner = (inner["rule"] as? [String] ?? []).contains(wanted)
        return MacBenchmarkOutcome(owner ? .pass : .fail, owner ? tr("Owner only") : tr("Administrators may unlock"))
    }


    static func hotCornersSecure(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let disableScreenSaver = 6
        let corners = ["tl", "tr", "bl", "br"].filter {
            if case .number(let action)? = context.sources.preference("wvous-\($0)-corner", domain: "com.apple.dock", scope: .currentUser) {
                return action == disableScreenSaver
            }
            return false
        }
        return MacBenchmarkOutcome(corners.isEmpty ? .pass : .fail, corners.isEmpty ? tr("No corner disables the screen saver") : tr("\(corners.count) corners disable the screen saver"))
    }

    static func powerSettingOff(_ context: MacBenchmarkContext, _ name: String?) -> MacBenchmarkOutcome {
        guard let name else { return MacBenchmarkOutcome(.notReadable) }
        return context.ask(.powerSettingOff, pmset, ["-g", "custom"], argument: name).outcome
    }


    static func securityAuditingOn(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let job = launchdJobLoaded(context, "com.apple.auditd")
        guard job.state == .pass else { return MacBenchmarkOutcome(job.state, job.state == .fail ? tr("Audit service not running") : job.observed) }
        return context.sources.file(atPath: "/etc/security/audit_control") == .missing
            ? MacBenchmarkOutcome(.fail, tr("No audit settings")) : MacBenchmarkOutcome(.pass, tr("Audit service running"))
    }

    static func auditFilesProtected(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let sources = context.sources
        let answer = MacBenchmarkAnswer(.audit) {
            $0.optional(sources.attributes(atPath: "/etc/security/audit_control")) { $0.rights($1) }
            $0.optional(sources.attributes(atPath: "/var/audit")) { $0.rights($1) }
            $0.optional(sources.contentsOfDirectory(atPath: "/var/audit")) { wire, names in
                wire.list(names.compactMap { sources.attributes(atPath: "/var/audit/" + $0) }) { $0.rights($1) }
            }
        }
        return answer.outcome { open, _ in open == 0 ? tr("Protected") : tr("\(open) records open to others") }
    }


    static func homeFoldersPrivate(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard let names = context.sources.contentsOfDirectory(atPath: "/Users") else { return MacBenchmarkOutcome(.notReadable) }
        let homes = names.filter { !$0.hasPrefix(".") && $0 != "Shared" && $0 != "Guest" }.compactMap { context.sources.attributes(atPath: "/Users/" + $0) }
        return MacBenchmarkAnswer(.homes) { $0.list(homes) { $0.rights($1) } }
            .outcome { open, all in open == 0 ? tr("All \(all) private") : tr("\(open) of \(all) open to other users") }
    }

    static func applicationsNotWorldWritable(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard let names = context.sources.contentsOfDirectory(atPath: "/Applications") else { return MacBenchmarkOutcome(.notReadable) }
        let programs = names.filter { $0.lowercased().hasSuffix(".app") }.compactMap { context.sources.attributes(atPath: "/Applications/" + $0) }
        return MacBenchmarkAnswer(.programs) { $0.list(programs) { $0.rights($1) } }
            .outcome { open, _ in open == 0 ? tr("None writable by all users") : tr("\(open) writable by all users") }
    }


    static func passwordPolicies(_ context: MacBenchmarkContext) -> [[String: Any]]? {
        let result = context.run(pwpolicy, ["-getaccountpolicies"])
        guard result.exitCode == 0 else { return nil }
        guard let start = result.stdout.range(of: "<?xml") else { return [] }
        guard let plist = (try? PropertyListSerialization.propertyList(from: Data(result.stdout[start.lowerBound...].utf8), format: nil)) as? [String: Any] else {
            return nil
        }
        return plist.values.compactMap { $0 as? [[String: Any]] }.flatMap(\.self)
    }

    static func passwordPolicy(_ context: MacBenchmarkContext, _ name: String?) -> MacBenchmarkOutcome {
        guard let policies = passwordPolicies(context) else { return MacBenchmarkOutcome(.notReadable) }
        let parameters = policies.compactMap { $0["policyParameters"] as? [String: Any] }
        func parameter(_ key: String) -> Int? { parameters.compactMap { ($0[key] as? NSNumber)?.intValue }.first }
        func judged(_ place: UInt8, _ value: Int?, shown: (Int) -> String, none: String) -> MacBenchmarkOutcome {
            let answer = MacBenchmarkAnswer(.policy) { $0.byte(place); $0.optional(value) { $0.number(Int64($1)) } }
            return MacBenchmarkOutcome(answer.state, value.map(shown) ?? none)
        }
        switch name {
        case "maxFailedAttempts":
            return judged(0, parameter("policyAttributeMaximumFailedAuthentications"), shown: { tr("Locked after \($0) attempts") }, none: tr("No limit"))
        case "minimumLength":
            let answer = MacBenchmarkAnswer(.minimumLength) { $0.list(policies.compactMap { $0["policyContent"] as? String }) { $0.exactText($1) } }
            return MacBenchmarkOutcome(answer.state, answer.numbers.first.map { tr("At least \($0) characters") } ?? tr("No minimum length"))
        case "maximumAge":
            return judged(2, parameter("policyAttributeExpiresEveryNDays"), shown: { tr("Changed every \($0) days") }, none: tr("Never has to be changed"))
        case "history":
            return judged(3, parameter("policyAttributePasswordHistoryDepth"), shown: { tr("Last \($0) not reused") }, none: tr("Old passwords may be reused"))
        default:
            return MacBenchmarkOutcome(.notReadable)
        }
    }


    static func volumesEncrypted(_ context: MacBenchmarkContext, isInternal: Bool) -> MacBenchmarkOutcome {
        let disks = context.run(diskutil, ["list", "-plist", isInternal ? "internal" : "external", "physical"])
        let apfs = context.run(diskutil, ["apfs", "list", "-plist"])
        guard disks.exitCode == 0, apfs.exitCode == 0,
              let diskList = (try? PropertyListSerialization.propertyList(from: Data(disks.stdout.utf8), format: nil)) as? [String: Any],
              let containerList = (try? PropertyListSerialization.propertyList(from: Data(apfs.stdout.utf8), format: nil)) as? [String: Any] else {
            return MacBenchmarkOutcome(.notReadable)
        }
        let partitions = isInternal ? [] : (diskList["AllDisksAndPartitions"] as? [[String: Any]] ?? []).flatMap { $0["Partitions"] as? [[String: Any]] ?? [] }
        return MacBenchmarkAnswer(.volumes) {
            $0.list(diskList["WholeDisks"] as? [String] ?? []) { $0.exactText($1) }
            $0.list(containerList["Containers"] as? [[String: Any]] ?? []) { wire, container in
                wire.optionalExactText(container["DesignatedPhysicalStore"] as? String)
                wire.list(container["Volumes"] as? [[String: Any]] ?? []) { wire, volume in
                    wire.list(volume["Roles"] as? [String] ?? []) { $0.exactText($1) }
                    wire.flag(volume["FileVault"] as? Bool == true || volume["Encryption"] as? Bool == true)
                }
            }
            $0.count(partitions.count { $0["Content"] as? String == "Apple_HFS" })
        }.outcome { open, all in
            if all == 0 { return isInternal ? tr("No user volumes") : tr("No external volumes") }
            return open == 0 ? tr("All \(all) encrypted") : tr("\(open) of \(all) not encrypted")
        }
    }
}
