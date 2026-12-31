import SwiftUI
import ENGFCore

struct InspectedBinaryCard: View {
    let path: String
    let offersLookup: Bool
    var offersScan = false

    private enum Reading {
        case pending
        case done(BinaryDetails)
        case unreadable(String)
    }

    @State private var reading: Reading = .pending
    @State private var showsLibraries = false
    @State private var hasScanner = false

    var body: some View {
        SectionCard(tr("Binary"), symbol: "shippingbox.fill") {
            switch reading {
            case .pending: ProgressView().controlSize(.small)
            case .unreadable(let why): Text(why).font(.callout).foregroundStyle(.secondary)
            case .done(let details): facts(details)
            }
        }
        .task(id: path) {
            reading = .pending
            showsLibraries = false
            let result = await Self.inspect(path)
            if !Task.isCancelled { reading = result }
        }
        .task(id: offersScan ? path : nil) { hasScanner = offersScan ? await AtomScanCard.isInstalled() : false }
    }

    @concurrent private static func inspect(_ path: String) async -> Reading {
        do {
            return .done(try BinaryDetails.inspect(path: path))
        } catch .tooLarge {
            return .unreadable(tr("Too large to read"))
        } catch .notAFile {
            return .unreadable(tr("Not a file"))
        } catch {
            return .unreadable(tr("Not readable"))
        }
    }

    private func facts(_ details: BinaryDetails) -> some View {
        let packed = details.looksPackedOrEncrypted
        return VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            InspectedCode.block("SHA-256", details.sha256)
            if offersLookup { ProgramLookup(sha256: details.sha256) }
            if offersScan && hasScanner { AtomScanCard(path: path, sha256: details.sha256) }
            KeyValueRow(tr("Size"), Formatting.bytes(UInt64(details.size)))
            KeyValueRow(tr("Architectures"), details.architectures.isEmpty ? tr("Not a Mach-O file") : details.architectures.joined(separator: ", "))
            KeyValueRow(tr("Entropy")) {
                Text(tr("\(details.entropy.formatted(.number.precision(.fractionLength(2)).locale(Localization.locale))) bits per byte")).tabularNumbers()
                    .foregroundStyle(packed ? Theme.attention : .primary)
            }
            if packed {
                Label(tr("Looks packed or encrypted"), systemImage: "exclamationmark.triangle.fill")
                    .font(.callout)
                    .foregroundStyle(Theme.attention)
                    .help(details.entropyOfWholeFile
                          ? tr("Its data is as random as compressed or encrypted data, which is how packers hide a program")
                          : tr("Its code is as random as compressed or encrypted data, which is how packers hide a program"))
            }
            if !details.libraries.isEmpty { libraries(details.libraries) }
        }
    }

    private func libraries(_ names: [String]) -> some View {
        DisclosureGroup(tr("Linked libraries (\(Formatting.count(names.count)))"), isExpanded: $showsLibraries) {
            VStack(alignment: .leading, spacing: Theme.Spacing.xs) {
                ForEach(names, id: \.self) { name in
                    InspectedCode.text(name).textSelection(.enabled).lineLimit(2).truncationMode(.middle)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}
