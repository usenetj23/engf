import CryptoKit
import Foundation
import ENGFCore

extension AppModel {
    static let hostsGuardInterval = Duration.seconds(3)
    static let hostsGuardRestoreLimit = 5
    nonisolated static var hostsGrantWarning: String { tr("macOS asks for the administrator password once. Afterwards any program that runs as you can change /etc/hosts without one, until you revoke it.") }
    static let hostsGuardWindow: TimeInterval = 60

    public var activeHostsProfile: HostsProfile? { hostsProfiles.first(where: \.isEnabled) }

    public func systemHostsText() -> String {
        guard let data = FileManager.default.contents(atPath: hostsPath), data.count <= HostsFile.maxBytes else { return "" }
        return String(decoding: data, as: UTF8.self)
    }

    private func keepableSystemHosts() -> String? {
        guard FileManager.default.fileExists(atPath: hostsPath) else { return "" }
        guard let data = FileManager.default.contents(atPath: hostsPath), data.count <= HostsFile.maxBytes else { return nil }
        return String(data: data, encoding: .utf8)
    }

    public var hostsAreApplied: Bool {
        guard let active = activeHostsProfile else { return false }
        return Self.normalized(systemHostsText()) == Self.normalized(active.content)
    }

    var hostsDifferFromOriginal: Bool {
        guard let original = hostsOriginal else { return false }
        return Self.normalized(systemHostsText()) != Self.normalized(original)
    }

    private static func normalized(_ text: String) -> String {
        text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline).map { $0.trimmingCharacters(in: .whitespaces) }
            .joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    @discardableResult
    public func addHostsProfile(name: String, content: String = "") -> HostsProfile? {
        guard hostsProfiles.count < HostsProfile.maxProfiles, HostsFile.analyze(content).isWritable else { return nil }
        let profile = HostsProfile(name: name, content: content)
        hostsProfiles.append(profile)
        persistHosts()
        return profile
    }

    public func updateHostsProfile(_ profile: HostsProfile) {
        guard let i = hostsProfiles.firstIndex(where: { $0.id == profile.id }), hostsProfiles[i] != profile,
              HostsFile.analyze(profile.content).isWritable else { return }
        hostsProfiles[i] = profile
        persistHosts()
    }

    public func deleteHostsProfile(_ id: UUID) {
        hostsProfiles.removeAll { $0.id == id }
        persistHosts()
    }

    public func setHostsProfileOn(_ id: UUID, _ on: Bool) {
        for i in hostsProfiles.indices { hostsProfiles[i].isEnabled = on && hostsProfiles[i].id == id }
        persistHosts()
    }

    public func switchHostsProfile(_ id: UUID, _ on: Bool) async {
        setHostsProfileOn(id, on)
        if on { await applyHosts() } else if hostsOriginal != nil { await applyHosts(restoringOriginal: true) }
    }

    @discardableResult
    public func importHostSwitch(from url: URL) -> Int {
        do {
            let data = try Data(contentsOf: url)
            let found = try HostsFile.profiles(fromHostSwitch: data)
            var added = 0
            for profile in found where hostsProfiles.count < HostsProfile.maxProfiles {
                var named = profile
                let names = Set(hostsProfiles.map(\.name))
                if names.contains(named.name) { named.name += " (HostSwitch)" }
                hostsProfiles.append(named)
                added += 1
            }
            persistHosts()
            return added
        } catch {
            fail(tr("Can’t import “\(url.lastPathComponent)”"), error.localizedDescription)
            return 0
        }
    }

    public func applyHosts(restoringOriginal: Bool = false) async {
        guard !hostsApplying else { return }
        let text: String
        if restoringOriginal {
            guard let original = hostsOriginal else { fail(tr("Nothing to restore"), tr("eNGF has not changed the hosts file yet.")); return }
            text = original
        } else {
            guard let active = activeHostsProfile else { fail(tr("No profile is on"), tr("Turn a profile on, then apply.")); return }
            text = active.content
        }
        guard HostsFile.analyze(text).isWritable else { fail(tr("Can’t write the hosts file"), tr("The text is not valid.")); return }
        if hostsOriginal == nil {
            guard let kept = keepableSystemHosts() else {
                fail(tr("Can’t write the hosts file"),
                     tr("The hosts file in place is larger than \(HostsFile.maxBytes / 1000) KB or cannot be read, so eNGF could not bring it back. Nothing was changed."))
                return
            }
            hostsOriginal = kept
            persistHosts()
        }
        hostsApplying = true
        defer { hostsApplying = false }
        if await writeHosts(text) { hostsRevision &+= 1 }
    }

    private func writeHosts(_ text: String) async -> Bool {
        refreshHostsAccess()
        if hostsCanWrite {
            do {
                try Data(text.utf8).write(to: URL(fileURLWithPath: hostsPath))
            } catch {
                fail(tr("Can’t write the hosts file"), error.localizedDescription)
                return false
            }
            flushResolverCache()
            return true
        }
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("engf-hosts-\(UUID().uuidString)")
        do {
            try Data(text.utf8).write(to: file, options: .atomic)
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        } catch {
            fail(tr("Can’t write the hosts file"), error.localizedDescription)
            return false
        }
        defer { try? FileManager.default.removeItem(at: file) }
        let shell = Self.hostsInstallScript(for: Data(text.utf8), waitingAt: file.path, target: hostsPath)
            + " && { /usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; true; }"
        return await runPrivileged(shell, failing: tr("Can’t write the hosts file"))
    }

    nonisolated static func hostsInstallScript(for text: Data, waitingAt file: String, target path: String, owner: String = "root:wheel") -> String {
        let target = shellQuoted(path)
        let pattern = shellQuoted(URL(fileURLWithPath: path).deletingLastPathComponent().path + "/.engf-hosts.XXXXXX")
        let digest = SHA256.hash(data: text).map { String(format: "%02x", $0) }.joined()
        return [
            "umask 077",
            "t=$(/usr/bin/mktemp \(pattern)) || exit 1",
            "trap '/bin/rm -f \"$t\"' EXIT",
            "trap 'exit 1' HUP INT TERM",
            "/usr/bin/head -c \(text.count + 1) \(shellQuoted(file)) > \"$t\" 2>/dev/null",
            "s=$(/usr/bin/env -i /usr/bin/shasum -a 256 < \"$t\")",
            "[ \"${s%% *}\" = \(digest) ] || { echo 'The text was changed by another program or could not be read. The hosts file is as it was.' >&2; exit 1; }",
            "[ ! -d \(target) ] || { echo 'The hosts file is a folder.' >&2; exit 1; }",
            "/usr/sbin/chown \(owner) \"$t\" && /bin/chmod 644 \"$t\" || exit 1",
            "/bin/ls -lde \(target) 2>/dev/null | /usr/bin/sed -n 's/^ *[0-9][0-9]*: //p' | /bin/chmod -E \"$t\" 2>/dev/null",
            "/bin/mv -f \"$t\" \(target)",
        ].joined(separator: "; ")
    }

    private nonisolated static func shellQuoted(_ text: String) -> String { "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'" }

    private func runPrivileged(_ shell: String, failing title: String) async -> Bool {
        let result = await hostsPrivilegedRun(shell, URL(fileURLWithPath: "/"))
        if result.status == 0 { return true }
        if !result.output.contains("User canceled") { fail(title, result.output.isEmpty ? tr("The change was not made.") : result.output) }
        return false
    }

    private func flushResolverCache() {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
        process.arguments = ["-flushcache"]
        try? process.run()
    }

    public func flushDNS() async {
        _ = await runPrivileged("/usr/bin/dscacheutil -flushcache; /usr/bin/killall -HUP mDNSResponder; true", failing: tr("Can’t flush the DNS cache"))
    }


    private var hostsAccessEntry: String? {
        let user = NSUserName()
        guard !user.isEmpty, user.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "._-".contains($0)) }) else { return nil }
        return "\(user) allow read,write,append,readattr,writeattr,readextattr,writeextattr"
    }

    public func refreshHostsAccess() {
        hostsCanWrite = FileManager.default.isWritableFile(atPath: hostsPath)
    }

    public func grantHostsAccess() async {
        guard permitsChange(by: .user) else { return }
        guard let entry = hostsAccessEntry else { fail(tr("Can’t give access"), tr("The account name has characters that cannot be used here.")); return }
        _ = await runPrivileged("/bin/chmod +a \"\(entry)\" \(Self.shellQuoted(hostsPath))", failing: tr("Can’t give access to the hosts file"))
        refreshHostsAccess()
    }

    public func revokeHostsAccess() async {
        guard permitsChange(by: .user), let entry = hostsAccessEntry else { return }
        _ = await runPrivileged("/bin/chmod -a \"\(entry)\" \(Self.shellQuoted(hostsPath))", failing: tr("Can’t withdraw access to the hosts file"))
        refreshHostsAccess()
        if !hostsCanWrite { updateSettings(by: .user) { $0.hostsGuardEnabled = false } }
    }


    func startHostsGuard() {
        tasks.append(Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.hostsGuardInterval)
                await self?.guardHostsOnce()
            }
        })
    }

    func guardHostsOnce() async {
        guard settings.hostsGuardEnabled, !hostsApplying, activeHostsProfile != nil else { return }
        refreshHostsAccess()
        guard hostsCanWrite, !hostsAreApplied else { return }
        let now = clock()
        hostsRestores.removeAll { !Due.isRecent($0, within: Self.hostsGuardWindow, now: now) }
        guard hostsRestores.count < Self.hostsGuardRestoreLimit else {
            updateSettings { $0.hostsGuardEnabled = false }
            fail(tr("The hosts guard stopped"), tr("Another program keeps changing the hosts file."))
            return
        }
        hostsRestores.append(now)
        await applyHosts()
    }

    func persistHosts() {
        if let data = try? JSONEncoder().encode(hostsProfiles) {
            persist(.setting(StoreKey.hostsProfiles, String(decoding: data, as: UTF8.self)))
        }
        if let original = hostsOriginal { persist(.setting(StoreKey.hostsOriginal, original)) }
    }
}
