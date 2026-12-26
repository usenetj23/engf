import Foundation

public enum ProgramWarning: Sendable, Hashable {
    case translocated
    case temporaryLocation
    case brokenSignature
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
            "macOS runs this application from a temporary copy because it was not moved after downloading."
        case .temporaryLocation:
            "This program runs from a temporary or downloads folder and its developer is not verified."
        case .brokenSignature:
            "This program is signed, but the signature does not validate."
        case .developmentCertificate:
            "This program is signed with a development certificate, not one for distribution."
        case .unreadableProgram:
            "eNGF could not read the program behind this connection. The name shown is only what the process reported, and nothing confirms it."
        case .gatekeeperOverridden:
            "Gatekeeper had stopped this program, and it was opened anyway."
        case .signatureInvalidated:
            "The code of this program changed while it ran, so its signature no longer vouches for it."
        case .malwareFound:
            "XProtect found malware in this program."
        case .secretRead:
            "This program, or one that started it, has just read passwords or keys that belong to another program."
        case .newServerOfFlawedProgram:
            "This version has a flaw that is used in attacks, and the program never used this server before."
        case .unsignedLibrary(let name, let others):
            others == 0 ? "This program has loaded a library that no developer signed: \(name)."
                        : "This program has loaded \(others + 1) libraries that no developer signed, among them \(name)."
        case .listensToKeyboard:
            "This program listens to the keys you type in other programs, and it wants to connect."
        case .internationalName(let unicode, let ascii, let mixes):
            mixes ? "The name \(unicode) mixes alphabets and may imitate another one. Its real form is \(ascii)."
                  : "The name \(unicode) is international. Its real form is \(ascii)."
        }
    }

    public static func of(_ app: AppIdentity, host: String?) -> [ProgramWarning] {
        var found: [ProgramWarning] = []
        if app.path.contains("/AppTranslocation/") {
            found.append(.translocated)
        } else if !app.signing.isVerified, isTemporary(app.path) {
            found.append(.temporaryLocation)
        }
        if app.signing.kind == .unsigned, app.signing.signerName != nil || app.signing.cdhash != nil { found.append(.brokenSignature) }
        if app.signing.isDevelopment == true { found.append(.developmentCertificate) }
        if app.path.isEmpty { found.append(.unreadableProgram) }
        if let host, let name = international(host) { found.append(name) }
        return found
    }

    public static func unsignedLibraries(_ paths: [String]) -> ProgramWarning? {
        guard let first = paths.first else { return nil }
        return .unsignedLibrary(name: visible(URL(fileURLWithPath: first).lastPathComponent), others: paths.count - 1)
    }

    private static func isTemporary(_ path: String) -> Bool {
        let folders = ["/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"]
        return folders.contains { path.hasPrefix($0) } || (path.hasPrefix("/Users/") && path.split(separator: "/").dropFirst(2).first == "Downloads")
    }

    private static func international(_ host: String) -> ProgramWarning? {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        var decodedAny = false, mixes = false
        let shown = labels.map { label -> String in
            guard label.lowercased().hasPrefix("xn--"), let decoded = Punycode.decode(String(label.dropFirst(4))) else { return label }
            decodedAny = true
            mixes = mixes || mixesAlphabets(decoded)
            return visible(decoded)
        }
        return decodedAny ? .internationalName(unicode: shown.joined(separator: "."), ascii: host, mixesAlphabets: mixes) : nil
    }

    private static func visible(_ label: String) -> String {
        String(String.UnicodeScalarView(label.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: "\u{FFFD}"
            default: scalar
            }
        }))
    }

    private static func mixesAlphabets(_ label: String) -> Bool {
        var seen = Set<Int>()
        for scalar in label.unicodeScalars where scalar.properties.isAlphabetic {
            switch scalar.value {
            case 0x41...0x24F: seen.insert(0)
            case 0x370...0x3FF: seen.insert(1)
            case 0x400...0x52F: seen.insert(2)
            default: break
            }
        }
        return seen.count > 1
    }
}
