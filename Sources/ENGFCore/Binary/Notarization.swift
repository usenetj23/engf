import Foundation
import Security

public enum Notarization: String, Sendable, Hashable {
    case apple
    case appStore
    case notarized
    case notConfirmed
    case notNotarized

    public var title: String {
        switch self {
        case .apple: tr("Not needed, signed by Apple")
        case .appStore: tr("From the Mac App Store")
        case .notarized: tr("Notarized by Apple")
        case .notConfirmed: tr("Not confirmed on this Mac")
        case .notNotarized: tr("Not notarized")
        }
    }

    public var reason: String {
        switch self {
        case .apple: tr("Apple signs its own software and does not notarize it.")
        case .appStore: tr("Apple reviews programs in the Mac App Store instead of notarizing them.")
        case .notarized: tr("macOS holds Apple's notarization ticket for this program.")
        case .notConfirmed: tr("No notarization ticket is stapled to it or kept by macOS. eNGF does not ask Apple, so it may still be notarized.")
        case .notNotarized: tr("Only a program signed with a Developer ID can be notarized.")
        }
    }

    nonisolated(unsafe) private static let notarizedRequirement = requirement("notarized")
    nonisolated(unsafe) private static let appStoreRequirement = requirement("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists")

    private static func requirement(_ text: String) -> SecRequirement? {
        var requirement: SecRequirement?
        return SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess ? requirement : nil
    }

    private static let noNetworkAccess: UInt32 = 1 << 29

    public struct Check: Sendable, Equatable {
        public var notarization: Notarization
        public var matchesSigning: Bool
    }

    public static func check(path: String, signing: CodeSigning, validatesExecutable: Bool) -> Check {
        if signing.kind == .appleSystem { return Check(notarization: .apple, matchesSigning: true) }
        guard signing.kind == .developerID, signing.isDevelopment != true else { return Check(notarization: .notNotarized, matchesSigning: true) }
        let attributes = CodeSignature.slices(of: path).running.map { [kSecCodeAttributeUniversalFileOffset: NSNumber(value: $0)] } ?? [:]
        var code: SecStaticCode?
        guard CodeSignature.canBeOpened(path), SecStaticCodeCreateWithPathAndAttributes(URL(fileURLWithPath: path) as CFURL, [], attributes as CFDictionary, &code) == errSecSuccess,
              let code else {
            return Check(notarization: .notConfirmed, matchesSigning: false)
        }
        let hash = codeDirectoryHash(code)
        let isSameCode = hash != nil && hash == signing.cdhash
        guard isSameCode || signing.cdhash == nil else { return Check(notarization: .notConfirmed, matchesSigning: false) }
        let skipsExecutable = validatesExecutable == false && isSameCode
        let scope = skipsExecutable ? kSecCSDoNotValidateExecutable | kSecCSDoNotValidateResources : kSecCSCheckNestedCode
        let flags = SecCSFlags(rawValue: scope | noNetworkAccess)
        let notarized = notarizedRequirement.map { SecStaticCodeCheckValidity(code, flags, $0) } ?? errSecCSReqFailed
        if notarized == errSecSuccess { return Check(notarization: .notarized, matchesSigning: true) }
        guard !brokenCode.contains(notarized) else { return Check(notarization: .notConfirmed, matchesSigning: true) }
        if let appStoreRequirement, SecStaticCodeCheckValidity(code, flags, appStoreRequirement) == errSecSuccess {
            return Check(notarization: .appStore, matchesSigning: true)
        }
        return Check(notarization: .notConfirmed, matchesSigning: true)
    }

    private static let brokenCode: Set<OSStatus> = [
        errSecCSSignatureFailed, errSecCSSignatureInvalid, errSecCSUnsigned, errSecCSResourcesInvalid, errSecCSResourcesNotFound,
        errSecCSResourcesNotSealed, errSecCSBadResource, errSecCSBadNestedCode, errSecCSBadMainExecutable, errSecCSInfoPlistFailed,
    ]

    private static func codeDirectoryHash(_ code: SecStaticCode) -> String? {
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
              let unique = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data else { return nil }
        return CodeSignature.hex([UInt8](unique))
    }
}
