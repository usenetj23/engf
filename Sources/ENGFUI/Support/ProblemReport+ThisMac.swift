import Foundation
import ENGFCore

nonisolated extension ProblemReport {
    public static func current(status: FilterStatus, mode: OperatingMode) -> ProblemReport {
        Localization.inEnglish {
            ProblemReport(appVersion: appVersionText(Bundle.main.infoDictionary), macOSVersion: macOSVersionText(),
                          mac: macText(), filter: filterText(status: status, mode: mode))
        }
    }

    static func appVersionText(_ info: [String: Any]?) -> String {
        let short = info?["CFBundleShortVersionString"] as? String
        let build = info?["CFBundleVersion"] as? String
        guard let short else { return build.map { "build \($0)" } ?? "source build" }
        guard let build, build != short else { return short }
        return "\(short) (\(build))"
    }

    static func macOSVersionText() -> String {
        let os = ProcessInfo.processInfo.operatingSystemVersion
        let parts = [os.majorVersion, os.minorVersion] + (os.patchVersion == 0 ? [] : [os.patchVersion])
        let number = parts.map(String.init).joined(separator: ".")
        guard let build = systemValue("kern.osversion") else { return number }
        return "\(number) (\(build))"
    }

    static func macText() -> String {
        #if arch(arm64)
        let processor = "Apple silicon"
        #else
        let processor = "Intel"
        #endif
        guard let model = systemValue("hw.model") else { return processor }
        return "\(model), \(processor)"
    }

    static func filterText(status: FilterStatus, mode: OperatingMode) -> String {
        guard status.isFiltering else { return status.text }
        return "\(status.text), \(mode.title) mode"
    }

    private static func systemValue(_ name: String) -> String? {
        var length = 0
        guard sysctlbyname(name, nil, &length, nil, 0) == 0, length > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: length)
        guard sysctlbyname(name, &buffer, &length, nil, 0) == 0 else { return nil }
        let value = String(decoding: buffer.prefix { $0 != 0 }, as: UTF8.self)
        return value.isEmpty ? nil : value
    }
}
