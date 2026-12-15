import Foundation
import Darwin
import Security

@_silgen_name("csops")
private func csops(_ pid: pid_t, _ ops: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int) -> Int32
@_silgen_name("csops_audittoken")
private func csops_audittoken(_ pid: pid_t, _ ops: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int,
                              _ token: UnsafeMutablePointer<audit_token_t>?) -> Int32

public final class AppIdentityResolver: @unchecked Sendable {
    private struct ProcessKey: Hashable { var pid: Int32; var version: Int32 }
    private struct FileStamp: Equatable { var device: Int32; var inode: UInt64; var size: Int64; var modified: Int; var modifiedNanos: Int }

    private let lock = NSLock()
    private var byPath: [String: (stamp: FileStamp, identity: AppIdentity)] = [:]
    private var byProcess: [ProcessKey: AppIdentity] = [:]
    private struct StarterKey: Hashable { var pid: Int32; var startSeconds: UInt64; var startMicros: UInt64; var cdhash: String; var status: UInt32 }
    private var byStarter: [StarterKey: ResponsibleApp] = [:]
    private let capacity: Int

    public init(capacity: Int) {
        self.capacity = max(16, capacity)
    }

    public convenience init() { self.init(capacity: 4096) }

    public static func executablePath(pid: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        return String(decoding: buffer.prefix(Int(length)).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    public static func isRunning(pid: Int32) -> Bool {
        kill(pid, 0) == 0 || errno == EPERM
    }

    public func identity(pid: Int32, fallbackName: String) -> AppIdentity {
        guard let path = Self.executablePath(pid: pid) else { return Self.unreadable(fallbackName) }
        var identity = identity(executablePath: path)
        if let running = Self.runningCodeHash(pid: pid) { identity.signing.cdhash = running }
        return identity
    }

    public func identity(executablePath path: String) -> AppIdentity {
        let stamp = Self.stamp(path)
        if let stamp, let hit = lock.withLock({ byPath[path] }), hit.stamp == stamp { return hit.identity }
        let url = URL(fileURLWithPath: path)
        let signed = Self.isBundledTool(url) ? url : Self.innerBundle(of: url) ?? url
        var identity = Self.describe(path: path, signing: Self.codeSigning(for: signed, fallback: url))
        if identity.signing.cdhash != nil, let hash = Self.codeHash(executablePath: path) { identity.signing.cdhash = hash }
        if let stamp {
            lock.withLock {
                if byPath.count >= capacity { byPath.removeAll(keepingCapacity: true) }
                byPath[path] = (stamp, identity)
            }
        }
        return identity
    }

    public func identity(auditToken token: audit_token_t, fallbackName: String) -> AppIdentity {
        let key = ProcessKey(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token))
        if let hit = lock.withLock({ byProcess[key] }) { return hit }
        var tokenCopy = token
        let tokenData = withUnsafeBytes(of: &tokenCopy) { Data($0) }
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributeAudit: tokenData] as CFDictionary, [], &code) == errSecSuccess,
              let code else {
            guard var identity = Self.executablePath(pid: key.pid).map({ identity(executablePath: $0) }) else { return Self.unreadable(fallbackName) }
            identity.signing.cdhash = Self.runningCodeHash(token)
            return identity
        }
        guard let path = Self.executablePath(pid: key.pid) else { return Self.unreadable(fallbackName) }
        var signing = Self.codeSigning(running: code)
        signing.cdhash = Self.runningCodeHash(token)
        let identity = Self.describe(path: path, signing: signing)
        lock.withLock {
            if byProcess.count >= capacity {
                byProcess = byProcess.filter { Self.isRunning(pid: $0.key.pid) }
                if byProcess.count >= capacity { byProcess.removeAll(keepingCapacity: true) }
            }
            byProcess[key] = identity
        }
        return identity
    }

    public func responsibleApp(for pid: Int32) -> ResponsibleApp? {
        guard let starter = ResponsibleProcess.pid(for: pid) else { return nil }
        let key = Self.starterKey(pid: starter)
        if let key, let known = lock.withLock({ byStarter[key] }) {
            return ResponsibleProcess.pid(for: pid) == starter && Self.starterKey(pid: starter) == key ? known : nil
        }
        guard let identity = runningIdentity(pid: starter), ResponsibleProcess.pid(for: pid) == starter else { return nil }
        let app = ResponsibleApp(name: identity.name, bundleID: identity.bundleID, path: identity.path, signing: identity.signing)
        if let key, Self.starterKey(pid: starter) == key {
            lock.withLock {
                if byStarter.count >= capacity { byStarter.removeAll(keepingCapacity: true) }
                byStarter[key] = app
            }
        }
        return app
    }

    private static func starterKey(pid: Int32) -> StarterKey? {
        var info = proc_bsdinfo()
        let size = Int32(MemoryLayout<proc_bsdinfo>.size)
        var status: UInt32 = 0
        guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size, let cdhash = runningCodeHash(pid: pid),
              csops(pid, csOpsStatus, &status, MemoryLayout<UInt32>.size) == 0 else { return nil }
        return StarterKey(pid: pid, startSeconds: info.pbi_start_tvsec, startMicros: info.pbi_start_tvusec, cdhash: cdhash, status: status)
    }

    func runningIdentity(pid: Int32) -> AppIdentity? {
        var code: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: pid] as CFDictionary, [], &code) == errSecSuccess,
              let code, let path = Self.executablePath(pid: pid) else { return nil }
        var signing = Self.codeSigning(running: code)
        signing.cdhash = Self.runningCodeHash(pid: pid)
        return Self.describe(path: path, signing: signing)
    }

    private static let csOpsCDHash: UInt32 = 5
    private static let csOpsStatus: UInt32 = 0
    private static let cdhashLength = 20

    public static func runningCodeHash(_ token: audit_token_t) -> String? {
        var token = token
        var buffer = [UInt8](repeating: 0, count: cdhashLength)
        let result = buffer.withUnsafeMutableBytes { csops_audittoken(audit_token_to_pid(token), csOpsCDHash, $0.baseAddress, cdhashLength, &token) }
        return result == 0 ? hex(buffer) : nil
    }

    static func runningCodeHash(pid: Int32) -> String? {
        var buffer = [UInt8](repeating: 0, count: cdhashLength)
        let result = buffer.withUnsafeMutableBytes { csops(pid, csOpsCDHash, $0.baseAddress, cdhashLength) }
        return result == 0 ? hex(buffer) : nil
    }

    public static func codeHash(executablePath path: String) -> String? {
        let slices = universalSlices(path)
        #if arch(arm64)
        let preferred = [(cpuARM64, subtypeARM64E), (cpuARM64, subtypeARM64All)]
        #else
        let preferred = [(cpuX86_64, subtypeX86All)]
        #endif
        for (cpu, subtype) in preferred {
            if let slice = slices.first(where: { $0.cpu == cpu && $0.subtype == subtype }) { return codeHash(path, offset: slice.offset) }
        }
        return codeHash(path, offset: nil)
    }

    public static func codeHashes(executablePath path: String) -> Set<String> {
        let slices = universalSlices(path)
        guard !slices.isEmpty else { return Set([codeHash(path, offset: nil)].compactMap { $0 }) }
        return Set(slices.compactMap { codeHash(path, offset: $0.offset) })
    }

    private static func codeHash(_ path: String, offset: UInt64?) -> String? {
        var code: SecStaticCode?
        let attributes: [CFString: Any] = offset.map { [kSecCodeAttributeUniversalFileOffset: NSNumber(value: $0)] } ?? [:]
        guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes as CFDictionary, &code) == errSecSuccess,
              let code else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let dict = info as? [String: Any] else { return nil }
        return (dict[kSecCodeInfoUnique as String] as? Data).map { hex([UInt8]($0)) }
    }

    private static let cpuX86_64: UInt32 = 0x0100_0007, cpuARM64: UInt32 = 0x0100_000c
    private static let subtypeX86All: UInt32 = 3, subtypeARM64All: UInt32 = 0, subtypeARM64E: UInt32 = 2
    private static let fatMagic: UInt32 = 0xcafe_babe
    private static let maxSlices = 16

    private static func universalSlices(_ path: String) -> [(cpu: UInt32, subtype: UInt32, offset: UInt64)] {
        let entry = 20, headerLength = 8
        guard let file = FileHandle(forReadingAtPath: path) else { return [] }
        defer { try? file.close() }
        guard let data = try? file.read(upToCount: headerLength + maxSlices * entry), data.count >= headerLength else { return [] }
        let bytes = [UInt8](data)
        func word(_ at: Int) -> UInt32 { bytes[at..<at + 4].reduce(0) { $0 << 8 | UInt32($1) } }
        let count = Int(word(4))
        guard word(0) == fatMagic, count <= maxSlices, bytes.count >= headerLength + count * entry else { return [] }
        return (0..<count).map { index in
            let at = headerLength + index * entry
            return (word(at), word(at + 4) & 0x00ff_ffff, UInt64(word(at + 8)))
        }
    }

    private static func hex(_ bytes: [UInt8]) -> String { bytes.map { String(format: "%02x", $0) }.joined() }

    private static func unreadable(_ name: String) -> AppIdentity {
        AppIdentity(name: name, tileHex: tileHex(for: name), path: "", signing: CodeSigning(kind: .unsigned), id: "process:\(name)")
    }

    private static func stamp(_ path: String) -> FileStamp? {
        var info = stat()
        guard stat(path, &info) == 0 else { return nil }
        return FileStamp(device: info.st_dev, inode: info.st_ino, size: info.st_size,
                         modified: info.st_mtimespec.tv_sec, modifiedNanos: info.st_mtimespec.tv_nsec)
    }

    private static let bundleExtensions: Set<String> = ["app", "xpc", "appex", "framework", "systemextension", "bundle", "plugin"]

    private static func innerBundle(of url: URL) -> URL? {
        var inner: URL?
        var current = URL(fileURLWithPath: "/")
        for component in url.pathComponents.dropFirst() {
            current.appendPathComponent(component)
            let ext = (component as NSString).pathExtension.lowercased()
            if bundleExtensions.contains(ext), ext != "framework" { inner = current }
        }
        return inner
    }

    private static func describe(path: String, signing: CodeSigning) -> AppIdentity {
        let url = URL(fileURLWithPath: path)
        let outerApp = outerApp(of: url)
        let innerBundle = innerBundle(of: url)
        let executableName = url.lastPathComponent

        guard let appURL = outerApp, let bundle = Bundle(url: appURL) else {
            let standalone = innerBundle.flatMap(Bundle.init(url:))
            let name = standalone.flatMap(displayName) ?? VersionedPath.programName(path) ?? executableName
            let bundleID = standalone?.bundleIdentifier
            return AppIdentity(name: name, tileHex: tileHex(for: bundleID ?? path), bundleID: bundleID, path: path, signing: signing)
        }
        if isBundledTool(url, in: appURL, innerBundle: innerBundle) {
            let identifier = signing.isVerified ? signing.identifier : nil
            return AppIdentity(name: executableName, tileHex: tileHex(for: identifier ?? path), bundleID: identifier, path: path,
                               signing: signing, containerBundleID: bundle.bundleIdentifier)
        }
        let appName = displayName(bundle) ?? appURL.deletingPathExtension().lastPathComponent
        var helperName: String?
        var helperBundleID: String?
        if let inner = innerBundle, inner != appURL, let helper = Bundle(url: inner) {
            helperName = displayName(helper) ?? inner.deletingPathExtension().lastPathComponent
            helperBundleID = helper.bundleIdentifier
        } else if url.deletingLastPathComponent().lastPathComponent != "MacOS" || executableName != (bundle.executableURL?.lastPathComponent ?? executableName) {
            helperName = executableName
        }
        let bundleID = bundle.bundleIdentifier
        return AppIdentity(name: appName, tileHex: tileHex(for: bundleID ?? appURL.path), bundleID: bundleID, path: path,
                           helperName: helperName, helperBundleID: helperBundleID, signing: signing)
    }

    private static let toolFolders: Set<String> = ["Developer", "Resources"]

    static func isBundledTool(_ url: URL, in appURL: URL, innerBundle: URL?) -> Bool {
        let inside = url.pathComponents.dropFirst(appURL.pathComponents.count)
        guard inside.first == "Contents", let folder = inside.dropFirst().first, toolFolders.contains(folder) else { return false }
        return innerBundle?.pathComponents == appURL.pathComponents
    }

    public static func owningApplication(executablePath path: String) -> (bundleID: String, isMain: Bool)? {
        let url = URL(fileURLWithPath: path)
        guard !isBundledTool(url), let app = outerApp(of: url), let bundle = Bundle(url: app),
              let bundleID = bundle.bundleIdentifier else { return nil }
        return (bundleID, url.path == app.appendingPathComponent("Contents/MacOS/\(bundle.executableURL?.lastPathComponent ?? "")").path)
    }

    private static func isBundledTool(_ url: URL) -> Bool {
        guard let app = outerApp(of: url), let inner = innerBundle(of: url) else { return false }
        return isBundledTool(url, in: app, innerBundle: inner)
    }

    private static func outerApp(of url: URL) -> URL? {
        var current = URL(fileURLWithPath: "/")
        for component in url.pathComponents.dropFirst() {
            current.appendPathComponent(component)
            if (component as NSString).pathExtension.lowercased() == "app" { return current }
        }
        return nil
    }

    private static func displayName(_ bundle: Bundle) -> String? {
        let info = bundle.localizedInfoDictionary ?? [:]
        let plain = bundle.infoDictionary ?? [:]
        for key in ["CFBundleDisplayName", "CFBundleName"] {
            if let s = (info[key] ?? plain[key]) as? String, !s.isEmpty { return s }
        }
        return nil
    }

    nonisolated(unsafe) private static let appleAnchor: SecRequirement? = requirement("anchor apple")
    nonisolated(unsafe) private static let appleGenericAnchor: SecRequirement? = requirement("anchor apple generic")

    private static func requirement(_ text: String) -> SecRequirement? {
        var req: SecRequirement?
        return SecRequirementCreateWithString(text as CFString, [], &req) == errSecSuccess ? req : nil
    }

    static func codeSigning(for primary: URL, fallback: URL) -> CodeSigning {
        var code: SecStaticCode?
        if SecStaticCodeCreateWithPath(primary as CFURL, [], &code) != errSecSuccess || code == nil {
            guard SecStaticCodeCreateWithPath(fallback as CFURL, [], &code) == errSecSuccess else { return CodeSigning(kind: .unsigned) }
        }
        guard let code else { return CodeSigning(kind: .unsigned) }
        let check = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        return classify(info: code) { SecStaticCodeCheckValidity(code, check, $0) == errSecSuccess }
    }

    static func codeSigning(running code: SecCode) -> CodeSigning {
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return CodeSigning(kind: .unsigned) }
        return classify(info: staticCode) { SecCodeCheckValidity(code, [], $0) == errSecSuccess }
    }

    private static func classify(info code: SecStaticCode, satisfies: (SecRequirement) -> Bool) -> CodeSigning {
        var infoRef: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &infoRef) == errSecSuccess,
              let info = infoRef as? [String: Any] else { return CodeSigning(kind: .unsigned) }
        guard info[kSecCodeInfoIdentifier as String] != nil else { return CodeSigning(kind: .unsigned) }

        let flags = (info[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let teamID = info[kSecCodeInfoTeamIdentifier as String] as? String
        let cdhash = (info[kSecCodeInfoUnique as String] as? Data).map { hex([UInt8]($0)) }
        let identifier = info[kSecCodeInfoIdentifier as String] as? String
        if flags & 0x0002 != 0 { return CodeSigning(kind: .adHoc, cdhash: cdhash) }

        if let appleAnchor, satisfies(appleAnchor) {
            return CodeSigning(kind: .appleSystem, signerName: "Apple", teamID: teamID, cdhash: cdhash, identifier: identifier)
        }
        if let appleGenericAnchor, satisfies(appleGenericAnchor) {
            var signing = CodeSigning(kind: .developerID, signerName: signerName(info) ?? teamID, teamID: teamID, cdhash: cdhash,
                                      identifier: identifier)
            if let name = leafName(info), name.hasPrefix("Apple Development") || name.hasPrefix("Mac Developer") { signing.isDevelopment = true }
            return signing
        }
        return CodeSigning(kind: .unsigned, signerName: signerName(info), teamID: teamID, cdhash: cdhash)
    }

    private static func leafName(_ info: [String: Any]) -> String? {
        guard let certs = info[kSecCodeInfoCertificates as String] as? [SecCertificate], let leaf = certs.first else { return nil }
        var cn: CFString?
        guard SecCertificateCopyCommonName(leaf, &cn) == errSecSuccess else { return nil }
        return cn as String?
    }

    private static func signerName(_ info: [String: Any]) -> String? {
        guard var name = leafName(info) else { return nil }
        if let colon = name.range(of: ": ") { name = String(name[colon.upperBound...]) }
        if name.hasSuffix(")"), let open = name.range(of: " (", options: .backwards) { name = String(name[..<open.lowerBound]) }
        return name.isEmpty ? nil : name
    }

    static func tileHex(for key: String) -> String {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in key.utf8 { hash = (hash ^ UInt64(byte)) &* 0x100000001b3 }
        let hue = Double(hash % 360) / 360.0
        let (r, g, b) = hsb(hue, 0.62, 0.72)
        return String(format: "#%02X%02X%02X", Int(r * 255), Int(g * 255), Int(b * 255))
    }

    private static func hsb(_ h: Double, _ s: Double, _ v: Double) -> (Double, Double, Double) {
        let i = Int(h * 6), f = h * 6 - Double(i)
        let p = v * (1 - s), q = v * (1 - f * s), t = v * (1 - (1 - f) * s)
        switch i % 6 {
        case 0: return (v, t, p)
        case 1: return (q, v, p)
        case 2: return (p, v, t)
        case 3: return (p, q, v)
        case 4: return (t, p, v)
        default: return (v, p, q)
        }
    }
}
