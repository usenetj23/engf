import SwiftUI
import ENGFCore

struct LocalRangesField: View {
    @Environment(AppModel.self) private var model
    @State private var text = ""

    var body: some View {
        TextField(tr("Extra local ranges"), text: $text, prompt: Text(tr("100.64.0.0/10, 203.0.113.7")))
            .infoHelp(tr("Addresses or CIDR blocks counted as the local network besides private and link-local ones, separated by commas or spaces. Entries that are not valid or cover too much are dropped."), more: tr("Add address ranges that eNGF should treat as the local network, besides private and link-local addresses. Write addresses or CIDR blocks separated by commas or spaces. Entries that are not valid or cover too much are dropped when you leave the field."))
            .onSubmit(commit)
            .onAppear { text = model.settings.localRanges.joined(separator: ", ") }
            .onDisappear(perform: commit)
    }

    private func commit() {
        let ranges = Self.parse(text)
        guard ranges != model.settings.localRanges else {
            text = ranges.joined(separator: ", ")
            return
        }
        if !model.updateSettingsFromWindow({ $0.localRanges = ranges }) || model.settings.localRanges != ranges {
            text = model.settings.localRanges.joined(separator: ", ")
        } else {
            text = ranges.joined(separator: ", ")
        }
    }

    static func parse(_ text: String) -> [String] {
        var seen = Set<String>()
        return text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }).compactMap { part in
            guard let block = CIDR(String(part)), block.isAcceptableLocalRange else { return nil }
            return seen.insert(block.description).inserted ? block.description : nil
        }
    }
}
