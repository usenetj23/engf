import Foundation

public enum ProgramWarning: Sendable, Hashable {
    case translocated
    case temporaryLocation
    case brokenSignature
    case replacedWhileRunning
    case developmentCertificate
    case unreadableProgram
    case gatekeeperOverridden, signatureInvalidated, malwareFound
    case secretRead
    case newServerOfFlawedProgram
    case unsignedLibrary(name: String, others: Int)
    case listensToKeyboard
    case internationalName(unicode: String, ascii: String, mixesAlphabets: Bool)

    public var text: String {
        switch self {
        case .translocated:
            tr("macOS runs this application from a temporary copy because it was not moved after downloading.")
        case .temporaryLocation:
            tr("This program runs from a temporary or downloads folder and its developer is not verified.")
        case .brokenSignature:
            tr("This program is signed, but the signature does not validate.")
        case .replacedWhileRunning:
            tr("This program was updated while it was running, so eNGF cannot check the signature of the version that runs. Open it again.")
        case .developmentCertificate:
            tr("This program is signed with a development certificate, not one for distribution.")
        case .unreadableProgram:
            tr("eNGF could not read the program behind this connection. The name shown is only what the process reported, and nothing confirms it.")
        case .gatekeeperOverridden:
            tr("Gatekeeper had stopped this program, and it was opened anyway.")
        case .signatureInvalidated:
            tr("The code of this program changed while it ran, so its signature no longer vouches for it.")
        case .malwareFound:
            tr("XProtect found malware in this program.")
        case .secretRead:
            tr("This program, or one that started it, has just read passwords or keys that belong to another program.")
        case .newServerOfFlawedProgram:
            tr("This version has a flaw that is used in attacks, and the program never used this server before.")
        case .unsignedLibrary(let name, let others):
            others == 0 ? tr("This program has loaded a library that no developer signed: \(name).")
                        : tr("This program has loaded \(others + 1) libraries that no developer signed, among them \(name).")
        case .listensToKeyboard:
            tr("This program listens to the keys you type in other programs, and it wants to connect.")
        case .internationalName(let unicode, let ascii, let mixes):
            mixes ? tr("The name \(unicode) mixes alphabets and may imitate another one. Its real form is \(ascii).")
                  : tr("The name \(unicode) is international. Its real form is \(ascii).")
        }
    }

    private static let plain: [ProgramWarning] = [.translocated, .temporaryLocation, .replacedWhileRunning, .brokenSignature, .developmentCertificate, .unreadableProgram]

    public static func of(_ app: AppIdentity, host: String?) -> [ProgramWarning] {
        let signing = app.signing
        let answer = FindingCore.ask(.program) {
            $0.text(app.path)
            $0.flag(signing.isVerified)
            $0.flag(signing.kind == .unsigned && (signing.signerName != nil || signing.cdhash != nil))
            $0.flag(signing.isReplaced == true); $0.flag(signing.isDevelopment == true)
            $0.optionalText(host)
        }
        guard var block = answer else { return [] }
        let found = block.list { plain[Int($0.number(UInt8.self))] }
        let name = block.optional { ProgramWarning.internationalName(unicode: $0.text(), ascii: host ?? "", mixesAlphabets: $0.flag()) }
        return found + [name].compactMap(\.self)
    }

    public static func unsignedLibraries(_ paths: [String]) -> ProgramWarning? {
        guard let first = paths.first else { return nil }
        var name = FindingCore.ask(.visibleName) { $0.text(URL(fileURLWithPath: first).lastPathComponent) }
        return .unsignedLibrary(name: name?.text() ?? "", others: paths.count - 1)
    }
}
