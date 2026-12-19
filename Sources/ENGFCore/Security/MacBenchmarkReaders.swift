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
        "timeServerSet": timeServerSet,
        "launchdJobLoaded": launchdJobLoaded,
        "timeMachineEncrypted": timeMachineEncrypted,
        "locationServicesOn": { context, _ in
            context.sources.locationServicesEnabled.map { MacBenchmarkOutcome($0 ? .pass : .fail, $0 ? "On" : "Off") } ?? MacBenchmarkOutcome(.notReadable)
        },
        "systemWideSettingsNeedAdmin": systemWideSettingsNeedAdmin,
        "hotCornersSecure": hotCornersSecure,
        "sleepOnBattery": sleepOnBattery,
        "powerSettingOff": powerSettingOff,
        "screenLockDelay": screenLockDelay,
        "passwordHintsRemoved": passwordHintsRemoved,
        "securityAuditingOn": securityAuditingOn,
        "installLogRetention": installLogRetention,
        "auditFilesProtected": auditFilesProtected,
        "homeFoldersPrivate": homeFoldersPrivate,
        "fileIntegrityOn": fileIntegrityOn,
        "systemVolumeSealed": systemVolumeSealed,
        "applicationsNotWorldWritable": applicationsNotWorldWritable,
        "passwordPolicy": passwordPolicy,
        "internalVolumesEncrypted": { context, _ in volumesEncrypted(context, isInternal: true) },
        "externalVolumesEncrypted": { context, _ in volumesEncrypted(context, isInternal: false) },
        "rootDisabled": rootDisabled,
        "sessionUnlockOwnerOnly": sessionUnlockOwnerOnly,
    ]

    static func read(_ name: String, argument: String?, context: MacBenchmarkContext) -> MacBenchmarkOutcome {
        guard let reader = all[name] else { return MacBenchmarkOutcome(.notReadable) }
        return reader(context, argument)
    }

    static func summary(of output: String) -> String? {
        let lines = output.split(separator: "\n").map { line -> String in
            let text = String(line)
            guard let end = text.range(of: "] ") else { return text.trimmingCharacters(in: .whitespaces) }
            return String(text[end.upperBound...]).trimmingCharacters(in: .whitespaces)
        }.filter { !$0.isEmpty }
        return lines.isEmpty ? nil : lines.prefix(2).joined(separator: ", ")
    }

    static func state(_ setting: MacSettingState, on: MacBenchmarkState) -> MacBenchmarkOutcome {
        switch setting {
        case .on: MacBenchmarkOutcome(on, "On")
        case .off: MacBenchmarkOutcome(on == .pass ? .fail : .pass, "Off")
        case .unknown: MacBenchmarkOutcome(.notReadable)
        }
    }

    static func number(_ text: String?) -> Int? { text.flatMap { Int($0.trimmingCharacters(in: .whitespaces)) } }


    static let softwareUpdatePlist = "/Library/Preferences/com.apple.SoftwareUpdate.plist"

    static func softwareUpdateCurrent(_ context: MacBenchmarkContext, _ argument: String?) -> MacBenchmarkOutcome {
        let days = number(argument) ?? 30
        guard let last = context.plist(atPath: softwareUpdatePlist)?["LastFullSuccessfulDate"] as? Date else {
            return MacBenchmarkOutcome(.fail, "No completed update check recorded")
        }
        let age = Int(context.sources.now.timeIntervalSince(last) / 86_400)
        return MacBenchmarkOutcome(age <= days ? .pass : .fail, age == 0 ? "Checked and installed today" : "Last checked and installed \(age) days ago")
    }

    static func timeServerSet(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard case .data(let data) = context.sources.file(atPath: "/etc/ntp.conf") else { return MacBenchmarkOutcome(.fail, "No time server set") }
        let server = String(decoding: data, as: UTF8.self).split(separator: "\n")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .first { $0.hasPrefix("server ") }
            .map { String($0.dropFirst("server ".count)).split(separator: " ").first.map(String.init) ?? "" }
        guard let server, !server.isEmpty else { return MacBenchmarkOutcome(.fail, "No time server set") }
        return MacBenchmarkOutcome(.pass, "Time server \(server)")
    }

    static func launchdJobLoaded(_ context: MacBenchmarkContext, _ label: String?) -> MacBenchmarkOutcome {
        guard let label, launchdJobs.contains(label) else { return MacBenchmarkOutcome(.notReadable) }
        let result = context.run(launchctl, ["print", "system/\(label)"])
        switch result.exitCode {
        case 0: return MacBenchmarkOutcome(.pass, "Running")
        case 113: return MacBenchmarkOutcome(.fail, "Not loaded")
        default: return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode))
        }
    }


    static func remoteManagementOff(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        if context.sources.file(atPath: MacSettingsReader.remoteManagementPath) == .missing { return MacBenchmarkOutcome(.pass, "Off") }
        return state(context.settings.remoteManagement, on: .fail)
    }

    static func timeMachineEncrypted(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let path = "/Library/Preferences/com.apple.TimeMachine.plist"
        switch context.sources.file(atPath: path) {
        case .missing: return MacBenchmarkOutcome(.pass, "No backup disk")
        case .unreadable: return MacBenchmarkOutcome(.notReadable)
        case .data: break
        }
        guard let plist = context.plist(atPath: path) else { return MacBenchmarkOutcome(.notReadable) }
        let destinations = plist["Destinations"] as? [[String: Any]] ?? []
        let unencrypted = destinations.count { $0["NotEncrypted"] != nil }
        if destinations.isEmpty { return MacBenchmarkOutcome(.pass, "No backup disk") }
        return MacBenchmarkOutcome(unencrypted == 0 ? .pass : .fail,
                                   unencrypted == 0 ? "All \(destinations.count) backup disks encrypted" : "\(unencrypted) of \(destinations.count) backup disks not encrypted")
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
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? "Required for all \(systemWideRights.count)" : "Not required for \(open) of \(systemWideRights.count)")
    }

    static func sessionUnlockOwnerOnly(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let wanted = "authenticate-session-owner"
        guard let screensaver = right("system.login.screensaver", context) else { return MacBenchmarkOutcome(.notReadable) }
        let rules = screensaver["rule"] as? [String] ?? []
        if rules.first == wanted { return MacBenchmarkOutcome(.pass, "Owner only") }
        guard let name = rules.first, let inner = right(name, context) else { return MacBenchmarkOutcome(.fail, "Administrators may unlock") }
        let owner = (inner["rule"] as? [String] ?? []).contains(wanted)
        return MacBenchmarkOutcome(owner ? .pass : .fail, owner ? "Owner only" : "Administrators may unlock")
    }


    static func hotCornersSecure(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let disableScreenSaver = 6
        let corners = ["tl", "tr", "bl", "br"].filter {
            if case .number(let action)? = context.sources.preference("wvous-\($0)-corner", domain: "com.apple.dock", scope: .currentUser) {
                return action == disableScreenSaver
            }
            return false
        }
        return MacBenchmarkOutcome(corners.isEmpty ? .pass : .fail, corners.isEmpty ? "No corner disables the screen saver" : "\(corners.count) corner disables the screen saver")
    }

    static func powerSettings(_ context: MacBenchmarkContext) -> [String: [String: Int]]? {
        let result = context.run(pmset, ["-g", "custom"])
        guard result.exitCode == 0 else { return nil }
        var sources: [String: [String: Int]] = [:]
        var current = ""
        for line in result.stdout.split(separator: "\n") {
            if line.hasSuffix(":") && !line.hasPrefix(" ") { current = String(line.dropLast()); continue }
            let parts = line.split(separator: " ", omittingEmptySubsequences: true)
            guard parts.count >= 2, let value = Int(parts[1]) else { continue }
            sources[current, default: [:]][String(parts[0])] = value
        }
        return sources
    }

    static func powerSettingOff(_ context: MacBenchmarkContext, _ name: String?) -> MacBenchmarkOutcome {
        guard let name, let sources = powerSettings(context) else { return MacBenchmarkOutcome(.notReadable) }
        let on = sources.filter { ($0.value[name] ?? 0) != 0 }.keys.sorted()
        return MacBenchmarkOutcome(on.isEmpty ? .pass : .fail, on.isEmpty ? "Off" : "On for \(on.joined(separator: ", "))")
    }

    static func sleepOnBattery(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard let sources = powerSettings(context) else { return MacBenchmarkOutcome(.notReadable) }
        guard let battery = sources["Battery Power"] else { return MacBenchmarkOutcome(.notApplicable, "No battery") }
        guard let sleep = battery["sleep"], let display = battery["displaysleep"] else { return MacBenchmarkOutcome(.notReadable) }
        let passes = (1...15).contains(sleep) && (1...10).contains(display) && display <= sleep
        return MacBenchmarkOutcome(passes ? .pass : .fail, "Display sleeps after \(display) min, Mac after \(sleep == 0 ? "never" : "\(sleep) min")")
    }

    static func screenLockDelay(_ context: MacBenchmarkContext, _ argument: String?) -> MacBenchmarkOutcome {
        let limit = number(argument) ?? 5
        let result = context.run(MacSettingsReader.sysadminctl, ["-screenLock", "status"], mergingStandardError: true)
        guard result.exitCode == 0 else { return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode)) }
        let text = result.stdout.lowercased()
        if text.contains("screenlock delay is immediate") { return MacBenchmarkOutcome(.pass, "Immediately") }
        if text.contains("screenlock is off") { return MacBenchmarkOutcome(.fail, "Never") }
        guard let match = text.range(of: #"screenlock delay is (\d+) seconds"#, options: .regularExpression),
              let seconds = Int(text[match].filter(\.isNumber)) else { return MacBenchmarkOutcome(.notReadable) }
        return MacBenchmarkOutcome(seconds <= limit ? .pass : .fail, "After \(seconds) seconds")
    }

    static func passwordHintsRemoved(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let result = context.run(dscl, [".", "-list", "/Users", "hint"])
        guard result.exitCode == 0 else { return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode)) }
        let hints = result.stdout.split(separator: "\n").count { $0.split(whereSeparator: \.isWhitespace).count >= 2 }
        return MacBenchmarkOutcome(hints == 0 ? .pass : .fail, hints == 0 ? "No hints" : hints == 1 ? "1 account has a hint" : "\(hints) accounts have a hint")
    }

    static func rootDisabled(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let result = context.run(dscl, ["/Local/Default", "read", "/Users/root", "AuthenticationAuthority"], mergingStandardError: true)
        if result.stdout.contains("No such key") { return MacBenchmarkOutcome(.pass, "Disabled") }
        if result.exitCode == 0, result.stdout.contains("AuthenticationAuthority:") { return MacBenchmarkOutcome(.fail, "Enabled") }
        return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode))
    }


    static func securityAuditingOn(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let job = launchdJobLoaded(context, "com.apple.auditd")
        guard job.state == .pass else { return MacBenchmarkOutcome(job.state, job.state == .fail ? "Audit service not running" : job.observed) }
        return context.sources.file(atPath: "/etc/security/audit_control") == .missing
            ? MacBenchmarkOutcome(.fail, "No audit settings") : MacBenchmarkOutcome(.pass, "Audit service running")
    }

    static func installLogRetention(_ context: MacBenchmarkContext, _ argument: String?) -> MacBenchmarkOutcome {
        let days = number(argument) ?? 365
        guard case .data(let data) = context.sources.file(atPath: "/etc/asl/com.apple.install") else { return MacBenchmarkOutcome(.notReadable) }
        let lines = String(decoding: data, as: UTF8.self).split(separator: "\n").filter { $0.contains("install.log") && !$0.hasPrefix("#") }
        guard !lines.isEmpty else { return MacBenchmarkOutcome(.notReadable) }
        let text = lines.joined(separator: " ")
        let ttl = text.range(of: #"ttl=(\d+)"#, options: .regularExpression).flatMap { Int(text[$0].filter(\.isNumber)) }
        let capped = text.contains("all_max=")
        let passes = (ttl ?? 0) >= days && !capped
        let kept = ttl.map { "Kept \($0) days" } ?? "No retention time"
        return MacBenchmarkOutcome(passes ? .pass : .fail, capped ? "\(kept), size limit for all files" : kept)
    }

    static func auditFilesProtected(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let sources = context.sources
        guard let control = sources.attributes(atPath: "/etc/security/audit_control") else { return MacBenchmarkOutcome(.fail, "No audit settings") }
        guard let folder = sources.attributes(atPath: "/var/audit") else { return MacBenchmarkOutcome(.fail, "No audit folder") }
        let controlSafe = control.owner == 0 && control.group == 0 && control.permissions & 0o337 == 0 && !control.hasAccessList
        let folderSafe = folder.owner == 0 && folder.group == 0 && folder.permissions & 0o077 == 0 && !folder.hasAccessList
        guard controlSafe && folderSafe else { return MacBenchmarkOutcome(.fail, controlSafe ? "Audit folder open to others" : "Audit settings open to others") }
        guard let records = sources.contentsOfDirectory(atPath: "/var/audit") else { return MacBenchmarkOutcome(.needsAdmin, "Settings and folder protected") }
        let open = records.count { name in
            guard let item = sources.attributes(atPath: "/var/audit/" + name) else { return false }
            return item.owner != 0 || item.group != 0 || item.permissions & 0o337 != 0 || item.hasAccessList
        }
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? "Protected" : "\(open) records open to others")
    }


    static func homeFoldersPrivate(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard let names = context.sources.contentsOfDirectory(atPath: "/Users") else { return MacBenchmarkOutcome(.notReadable) }
        var homes = 0
        var open = 0
        for name in names where !name.hasPrefix(".") && name != "Shared" && name != "Guest" {
            guard let item = context.sources.attributes(atPath: "/Users/" + name) else { continue }
            homes += 1
            if ![0o700, 0o711].contains(item.permissions & 0o777) { open += 1 }
        }
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? "All \(homes) private" : "\(open) of \(homes) open to other users")
    }

    static func applicationsNotWorldWritable(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        guard let names = context.sources.contentsOfDirectory(atPath: "/Applications") else { return MacBenchmarkOutcome(.notReadable) }
        let open = names.filter { $0.lowercased().hasSuffix(".app") }.count { name in
            (context.sources.attributes(atPath: "/Applications/" + name)?.permissions ?? 0) & 0o002 != 0
        }
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? "None writable by all users" : "\(open) writable by all users")
    }

    static func fileIntegrityOn(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let result = context.run(nvram, ["boot-args"], mergingStandardError: true)
        if result.stdout.contains("data was not found") { return MacBenchmarkOutcome(.pass, "On") }
        guard result.exitCode == 0 else { return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode)) }
        let off = result.stdout.contains("amfi_get_out_of_my_way=1") || result.stdout.contains("amfi_get_out_of_my_way=0x1")
        return MacBenchmarkOutcome(off ? .fail : .pass, off ? "Turned off by a boot argument" : "On")
    }

    static func systemVolumeSealed(_ context: MacBenchmarkContext, _: String?) -> MacBenchmarkOutcome {
        let result = context.run(mount, [])
        guard result.exitCode == 0, let root = result.stdout.split(separator: "\n").first(where: { $0.contains(" on / (") }) else {
            return MacBenchmarkOutcome(.notReadable, MacBenchmarkRunner.noAnswer(result.exitCode))
        }
        let sealed = root.contains("sealed")
        return MacBenchmarkOutcome(sealed ? .pass : .fail, sealed ? "Sealed" : "Not sealed")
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
        func judged(_ value: Int?, passes: (Int) -> Bool, shown: (Int) -> String, none: String) -> MacBenchmarkOutcome {
            guard let value else { return MacBenchmarkOutcome(.fail, none) }
            return MacBenchmarkOutcome(passes(value) ? .pass : .fail, shown(value))
        }
        switch name {
        case "maxFailedAttempts":
            return judged(parameter("policyAttributeMaximumFailedAuthentications"), passes: { $0 <= 5 }, shown: { "Locked after \($0) attempts" }, none: "No limit")
        case "minimumLength":
            let lengths = policies.compactMap { $0["policyContent"] as? String }.compactMap { content -> Int? in
                guard let match = content.range(of: #"policyAttributePassword matches '\.\{(\d+),"#, options: .regularExpression) else { return nil }
                return Int(content[match].filter(\.isNumber))
            }
            return judged(lengths.max(), passes: { $0 >= 15 }, shown: { "At least \($0) characters" }, none: "No minimum length")
        case "maximumAge":
            return judged(parameter("policyAttributeExpiresEveryNDays"), passes: { $0 <= 365 }, shown: { "Changed every \($0) days" }, none: "Never has to be changed")
        case "history":
            return judged(parameter("policyAttributePasswordHistoryDepth"), passes: { $0 >= 24 }, shown: { "Last \($0) not reused" }, none: "Old passwords may be reused")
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
        let wholeDisks = Set(diskList["WholeDisks"] as? [String] ?? [])
        var volumes = 0
        var open = 0
        for container in containerList["Containers"] as? [[String: Any]] ?? [] {
            guard let store = container["DesignatedPhysicalStore"] as? String,
                  let whole = store.range(of: #"^disk\d+"#, options: .regularExpression).map({ String(store[$0]) }),
                  wholeDisks.contains(whole) else { continue }
            for volume in container["Volumes"] as? [[String: Any]] ?? [] {
                let roles = volume["Roles"] as? [String] ?? []
                guard roles.isEmpty || roles.contains("Data") || roles.contains("System") else { continue }
                volumes += 1
                if volume["FileVault"] as? Bool != true && volume["Encryption"] as? Bool != true { open += 1 }
            }
        }
        if !isInternal {
            let hfs = (diskList["AllDisksAndPartitions"] as? [[String: Any]] ?? [])
                .flatMap { $0["Partitions"] as? [[String: Any]] ?? [] }
                .count { $0["Content"] as? String == "Apple_HFS" }
            volumes += hfs
            open += hfs
        }
        if volumes == 0 { return MacBenchmarkOutcome(.pass, isInternal ? "No user volumes" : "No external volumes") }
        return MacBenchmarkOutcome(open == 0 ? .pass : .fail, open == 0 ? "All \(volumes) encrypted" : "\(open) of \(volumes) not encrypted")
    }
}
