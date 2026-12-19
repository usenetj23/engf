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


    static func slices(of path: String) -> (offsets: [UInt64], running: UInt64?) {
        guard let file = FileHandle(forReadingAtPath: path) else { return ([], nil) }
        defer { try? file.close() }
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
        let attributes = offset.map { [kSecCodeAttributeUniversalFileOffset: NSNumber(value: $0)] } ?? [:]
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes as CFDictionary, &code) == errSecSuccess,
              let code, let information = information(code) else { return nil }
        return (information[kSecCodeInfoUnique as String] as? Data).map { hex([UInt8]($0)) }
    }

    static func onDisk(_ primary: URL, fallback: URL) -> CodeSigning {
        var code: SecStaticCode?
        if SecStaticCodeCreateWithPath(primary as CFURL, [], &code) != errSecSuccess || code == nil {
            guard SecStaticCodeCreateWithPath(fallback as CFURL, [], &code) == errSecSuccess else { return CodeSigning(kind: .unsigned) }
        }
        guard let code else { return CodeSigning(kind: .unsigned) }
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
            return CodeSigning(kind: .unsigned, signerName: leaf.flatMap(signer), teamID: team, cdhash: hash)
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
