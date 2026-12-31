import Darwin
import ENGFRust
import Foundation
import Security

@_silgen_name("csops")
private func csops(_ pid: pid_t, _ operation: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int) -> Int32
@_silgen_name("csops_audittoken")
private func csops_audittoken(_ pid: pid_t, _ operation: UInt32, _ buffer: UnsafeMutableRawPointer?, _ size: Int,
                              _ token: UnsafeMutablePointer<audit_token_t>?) -> Int32

enum CodeSignature {
    private static let statusOperation: UInt32 = 0
    private static let hashOperation: UInt32 = 5
    private static let identityOperation: UInt32 = 11
    private static let teamOperation: UInt32 = 14
    private static let categoryOperation: UInt32 = 17
    private static let blobHeaderBytes = 8
    private static let hashBytes = 20
    private static let universalHeaderBytes = 8 + 16 * 20

    nonisolated(unsafe) private static let byApple = requirement("anchor apple")
    nonisolated(unsafe) private static let byAppleIssuedCertificate = requirement("anchor apple generic")

    private static func requirement(_ text: String) -> SecRequirement? {
        var requirement: SecRequirement?
        return SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess ? requirement : nil
    }


    static func kernelHash(pid: Int32) -> String? {
        var hash = [UInt8](repeating: 0, count: hashBytes)
        return hash.withUnsafeMutableBytes { csops(pid, hashOperation, $0.baseAddress, hashBytes) } == 0 ? hex(hash) : nil
    }

    static func kernelHash(token: audit_token_t) -> String? {
        var token = token, hash = [UInt8](repeating: 0, count: hashBytes)
        let pid = audit_token_to_pid(token)
        return hash.withUnsafeMutableBytes { csops_audittoken(pid, hashOperation, $0.baseAddress, hashBytes, &token) } == 0 ? hex(hash) : nil
    }

    static func kernelStatus(pid: Int32) -> UInt32? {
        var status: UInt32 = 0
        return csops(pid, statusOperation, &status, MemoryLayout<UInt32>.size) == 0 ? status : nil
    }

    static func kernelStatus(token: audit_token_t) -> UInt32? {
        var token = token, status: UInt32 = 0
        let pid = audit_token_to_pid(token)
        return csops_audittoken(pid, statusOperation, &status, MemoryLayout<UInt32>.size, &token) == 0 ? status : nil
    }

    static func kernelCategory(pid: Int32? = nil, token: audit_token_t?) -> UInt32? {
        var category: UInt32 = 0
        let size = MemoryLayout<UInt32>.size
        guard var token else { return pid.flatMap { csops($0, categoryOperation, &category, size) == 0 ? category : nil } }
        return csops_audittoken(audit_token_to_pid(token), categoryOperation, &category, size, &token) == 0 ? category : nil
    }

    enum TokenState: Equatable {
        case current
        case stale
        case unknown(Int32)
    }

    static func tokenState(_ token: audit_token_t) -> TokenState {
        var token = token, status: UInt32 = 0
        let pid = audit_token_to_pid(token)
        if csops_audittoken(pid, statusOperation, &status, MemoryLayout<UInt32>.size, &token) == 0 { return .current }
        let code = errno
        return code == ESRCH ? .stale : .unknown(code)
    }

    static func kernelSigningID(token: audit_token_t) -> String? { kernelText(identityOperation, audit_token_to_pid(token), token) }
    static func kernelTeamID(token: audit_token_t) -> String? { kernelText(teamOperation, audit_token_to_pid(token), token) }

    static func claimedSigner(pid: Int32, token: audit_token_t?) -> ClaimedSigner? {
        guard let status = token.map({ kernelStatus(token: $0) }) ?? kernelStatus(pid: pid) else { return nil }
        let claimed = ClaimedSigner(identifier: kernelText(identityOperation, pid, token), teamID: kernelText(teamOperation, pid, token), status: status)
        return claimed.identifier == nil && claimed.teamID == nil ? nil : claimed
    }

    private static func kernelText(_ operation: UInt32, _ pid: Int32, _ token: audit_token_t?) -> String? {
        var blob = [UInt8](repeating: 0, count: blobHeaderBytes + 1024)
        let result = blob.withUnsafeMutableBytes { bytes in
            guard var token else { return csops(pid, operation, bytes.baseAddress, bytes.count) }
            return csops_audittoken(pid, operation, bytes.baseAddress, bytes.count, &token)
        }
        guard result == 0 else { return nil }
        let length = blob[4..<blobHeaderBytes].reduce(0) { $0 << 8 | Int($1) }
        guard length > blobHeaderBytes, length <= blob.count else { return nil }
        let text = String(validating: blob[blobHeaderBytes..<length].prefix { $0 != 0 }, as: UTF8.self)
        return text.flatMap { $0.isEmpty ? nil : $0 }
    }


    private static let openedForAny = ["CodeSignature", "CodeEntitlements", "CodeEntitlementDER"] + (1...5).map { "CodeRequirements-\($0)" }
    private static let openedForFiles = ["CodeDirectory", "CodeTopDirectory"]

    static func canBeOpened(_ path: String, isRunning: Bool = false) -> Bool {
        switch kind(path) {
        case nil: return true
        case S_IFREG:
            let folder = (path as NSString).deletingLastPathComponent as NSString, above = folder.deletingLastPathComponent as NSString
            let isInMacOS = folder.lastPathComponent.lowercased() == "macos"
            let around = !isInMacOS ? [folder] : above.lastPathComponent.lowercased() == "contents" ? [above] : [folder, above]
            return around.allSatisfy { hasSignatureOfFiles(in: $0 as String, isRunning: isRunning) }
        case S_IFDIR:
            guard let bundle = bundle(at: URL(fileURLWithPath: path, isDirectory: true)) else { return true }
            guard let program = CFBundleCopyExecutableURL(bundle) as URL?, let support = CFBundleCopySupportFilesDirectoryURL(bundle) as URL? else { return false }
            return [nil, S_IFREG].contains(kind(program.path)) && hasSignatureOfFiles(in: support.path, isRunning: isRunning)
        default: return false
        }
    }

    static func isReadable(_ path: String) -> Bool {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return false }
        defer { close(descriptor) }
        var status = stat()
        return fstat(descriptor, &status) == 0 && status.st_mode & S_IFMT == S_IFREG && status.st_size <= largestProgram
    }

    private static let largestProgram: off_t = 2 << 30

    private static func kind(_ path: String) -> mode_t? {
        var info = stat()
        return stat(path, &info) == 0 ? info.st_mode & S_IFMT : nil
    }

    private static func hasSignatureOfFiles(in folder: String, isRunning: Bool) -> Bool {
        let signature = folder + "/_CodeSignature/"
        let opened = openedForAny.map { signature + $0 } + (isRunning ? [] : openedForFiles.map { signature + $0 } + [folder + "/CodeResources"])
        return opened.allSatisfy { [nil, S_IFREG, S_IFDIR].contains(kind($0)) }
    }

    private static let readBundle: (@convention(c) (CFAllocator?, CFURL) -> Unmanaged<CFBundle>?)? =
        dlsym(UnsafeMutableRawPointer(bitPattern: -2), "_CFBundleCreateUnique").map { unsafeBitCast($0, to: (@convention(c) (CFAllocator?, CFURL) -> Unmanaged<CFBundle>?).self) }

    private static func bundle(at url: URL) -> CFBundle? {
        readBundle.map { $0(nil, url as CFURL)?.takeRetainedValue() } ?? CFBundleCreate(nil, url as CFURL)
    }

    static func slices(of path: String) -> (offsets: [UInt64], running: UInt64?) {
        let descriptor = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK)
        guard descriptor >= 0 else { return ([], nil) }
        let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        var status = stat()
        guard fstat(descriptor, &status) == 0, status.st_mode & S_IFMT == S_IFREG else { return ([], nil) }
        guard let header = try? file.read(upToCount: universalHeaderBytes) else { return ([], nil) }
        #if arch(arm64)
        let appleSilicon = true
        #else
        let appleSilicon = false
        #endif
        var running: Int64 = -1
        var offsets = [UInt64](repeating: 0, count: 16)
        let count = header.withUnsafeBytes { bytes in
            offsets.withUnsafeMutableBufferPointer { out in
                engf_universal_slices(bytes.bindMemory(to: UInt8.self).baseAddress, bytes.count, appleSilicon, out.baseAddress,
                                      out.count, &running)
            }
        }
        return (Array(offsets.prefix(min(count, offsets.count))), running < 0 ? nil : UInt64(running))
    }

    static func fileHash(_ path: String, slice offset: UInt64?) -> String? {
        canBeOpened(path) ? code(at: path, slice: offset).flatMap(hash) : nil
    }

    private static func code(at path: String, slice offset: UInt64?) -> SecStaticCode? {
        let attributes = offset.map { [kSecCodeAttributeUniversalFileOffset: NSNumber(value: $0)] } ?? [:]
        var code: SecStaticCode?
        return SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes as CFDictionary, &code) == errSecSuccess ? code : nil
    }

    private static func hash(_ code: SecStaticCode) -> String? { (information(code)?[kSecCodeInfoUnique as String] as? Data).map { hex([UInt8]($0)) } }

    static func onDisk(_ path: String, holding wanted: String) -> CodeSigning? {
        guard canBeOpened(path) else { return nil }
        let offsets = slices(of: path).offsets
        for offset in offsets.isEmpty ? [nil] : offsets.map(Optional.some) {
            guard let code = code(at: path, slice: offset), hash(code) == wanted else { continue }
            let signing = onDisk(code)
            return signing.cdhash == wanted && hash(code) == wanted ? signing : nil
        }
        return nil
    }

    static func onDisk(_ primary: URL, fallback: URL) -> CodeSigning {
        var code: SecStaticCode?
        if !canBeOpened(primary.path) || SecStaticCodeCreateWithPath(primary as CFURL, [], &code) != errSecSuccess || code == nil {
            guard canBeOpened(fallback.path), SecStaticCodeCreateWithPath(fallback as CFURL, [], &code) == errSecSuccess else { return CodeSigning(kind: .unsigned) }
        }
        return code.map(onDisk) ?? CodeSigning(kind: .unsigned)
    }

    private static func onDisk(_ code: SecStaticCode) -> CodeSigning {
        let flags = SecCSFlags(rawValue: kSecCSDoNotValidateResources)
        return classify(code) { SecStaticCodeCheckValidity(code, flags, $0) == errSecSuccess }
    }

    static func running(_ code: SecCode) -> CodeSigning {
        var file: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file else { return CodeSigning(kind: .unsigned) }
        return classify(file) { SecCodeCheckValidity(code, [], $0) == errSecSuccess }
    }

    private static func information(_ code: SecStaticCode) -> [String: Any]? {
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess else { return nil }
        return information as? [String: Any]
    }

    private static func classify(_ code: SecStaticCode, satisfies: (SecRequirement) -> Bool) -> CodeSigning {
        guard let information = information(code), let identifier = information[kSecCodeInfoIdentifier as String] as? String else {
            return CodeSigning(kind: .unsigned)
        }
        let flags = (information[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
        let team = information[kSecCodeInfoTeamIdentifier as String] as? String
        let hash = (information[kSecCodeInfoUnique as String] as? Data).map { hex([UInt8]($0)) }
        let isAdHoc = flags & 0x0002 != 0
        if isAdHoc { return CodeSigning(kind: .adHoc, cdhash: hash) }
        let leaf = leafCommonName(information)
        if let byApple, satisfies(byApple) {
            return CodeSigning(kind: .appleSystem, signerName: "Apple", teamID: team, cdhash: hash, identifier: identifier)
        }
        guard let byAppleIssuedCertificate, satisfies(byAppleIssuedCertificate) else {
            var signing = CodeSigning(kind: .unsigned, signerName: leaf.flatMap(signer), teamID: team, cdhash: hash)
            signing.claimed = ClaimedSigner(identifier: identifier, teamID: team, status: flags)
            return signing
        }
        var signing = CodeSigning(kind: .developerID, signerName: leaf.flatMap(signer) ?? team, teamID: team, cdhash: hash, identifier: identifier)
        if let leaf, leaf.hasPrefix("Apple Development") || leaf.hasPrefix("Mac Developer") { signing.isDevelopment = true }
        return signing
    }

    private static func leafCommonName(_ information: [String: Any]) -> String? {
        guard let leaf = (information[kSecCodeInfoCertificates as String] as? [SecCertificate])?.first else { return nil }
        var name: CFString?
        return SecCertificateCopyCommonName(leaf, &name) == errSecSuccess ? name as String? : nil
    }

    static func signer(_ commonName: String) -> String? {
        var name = Substring(commonName)
        if let colon = name.range(of: ": ") { name = name[colon.upperBound...] }
        if name.hasSuffix(")"), let team = name.range(of: " (", options: .backwards) { name = name[..<team.lowerBound] }
        return name.isEmpty ? nil : String(name)
    }

    static func hex(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef".utf8)
        return String(decoding: bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 0xf)]] }, as: UTF8.self)
    }
}
