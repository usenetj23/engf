import Foundation
import Security

public enum InternetAccessPolicyLoader {
    public static let names = ["InternetAccessPolicy.plist", "InternetAccessPolicy.json"]

    public static func load(bundle: URL) -> InternetAccessPolicy? {
        loadSet(bundle: bundle).app
    }

    public static func loadSet(bundle: URL) -> InternetAccessPolicySet {
        let appFile = policyFile(in: bundle.appendingPathComponent("Contents/Resources"))
        let candidates = components(in: bundle)
        guard appFile != nil || !candidates.isEmpty, isSignedByADeveloper(bundle) else { return InternetAccessPolicySet() }
        let app = appFile.flatMap { policy(file: $0, bundle: bundle) }
        return InternetAccessPolicySet(app: app, components: readComponents(candidates))
    }

    private static func readComponents(_ candidates: [(name: String, relativePath: String, url: URL, file: URL)]) -> [InternetAccessPolicySet.Component] {
        candidates.compactMap { candidate in
            policy(file: candidate.file, bundle: candidate.url).map {
                InternetAccessPolicySet.Component(name: candidate.name, relativePath: candidate.relativePath, policy: $0)
            }
        }
    }

    static func componentsForTesting(in bundle: URL) -> [InternetAccessPolicySet.Component] {
        readComponents(components(in: bundle))
    }

    private static func policyFile(in resources: URL) -> URL? {
        names.map { resources.appendingPathComponent($0) }.first { FileManager.default.isReadableFile(atPath: $0.path) }
    }

    private static func policy(file: URL, bundle: URL) -> InternetAccessPolicy? {
        let size = (try? file.resourceValues(forKeys: [.fileSizeKey]))?.fileSize ?? Int.max
        guard size <= InternetAccessPolicy.maxBytes, let data = try? Data(contentsOf: file, options: .mappedIfSafe),
              let policy = InternetAccessPolicy(data: data) else { return nil }
        guard let strings = Bundle(url: bundle) else { return policy }
        return policy.localized { strings.localizedString(forKey: $0, value: $0, table: "InternetAccessPolicy") }
    }

    private static func components(in bundle: URL) -> [(name: String, relativePath: String, url: URL, file: URL)] {
        var result: [(name: String, relativePath: String, url: URL, file: URL)] = []
        for place in InternetAccessPolicySet.componentFolders {
            let folder = bundle.appendingPathComponent(place.folder)
            guard let entries = try? FileManager.default.contentsOfDirectory(atPath: folder.path) else { continue }
            for entry in entries.sorted() where result.count < InternetAccessPolicySet.maxComponents {
                let url = folder.appendingPathComponent(entry)
                guard place.extensions.contains(url.pathExtension.lowercased()),
                      let file = policyFile(in: url.appendingPathComponent(place.resources)) else { continue }
                result.append((url.deletingPathExtension().lastPathComponent, "\(place.folder)/\(entry)", url, file))
            }
        }
        return result
    }

    static func isSignedByADeveloper(_ bundle: URL) -> Bool {
        var code: SecStaticCode?
        guard CodeSignature.canBeOpened(bundle.path), SecStaticCodeCreateWithPath(bundle as CFURL, [], &code) == errSecSuccess, let code else { return false }
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("""
            anchor apple or (anchor apple generic and ((certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ \
            and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */) \
            or certificate leaf[field.1.2.840.113635.100.6.1.9] /* exists */))
            """ as CFString,
                                             [], &requirement) == errSecSuccess, let requirement else { return false }
        return SecStaticCodeCheckValidityWithErrors(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures), requirement, nil) == errSecSuccess
    }
}
