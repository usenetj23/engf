import Foundation
import Security

public enum OwnSignature {
    #if DEBUG
    public static let teamID: String? = signedTeamID ?? "ENGFTEST01"
    #else
    public static let teamID: String? = signedTeamID
    #endif

    public static var fixtureSigning: CodeSigning { CodeSigning(kind: .developerID, teamID: teamID) }

    private static let signedTeamID: String? = {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { return nil }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else { return nil }
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess else { return nil }
        return (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String
    }()
}
