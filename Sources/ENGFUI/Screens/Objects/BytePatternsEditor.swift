import SwiftUI
import ENGFCore

struct BytePatternsEditor: View {
    @Environment(AppModel.self) private var model
    let groupID: UUID
    @State private var hex = ""
    @State private var offset = ""
    @State private var offsetEnd = ""
    @State private var direction = BytePattern.Direction.outbound
    @State private var message: String?

    private var patterns: [BytePattern] { model.hostGroups.first { $0.id == groupID }?.patterns ?? [] }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            HStack(spacing: Theme.Spacing.s) {
                Text(tr("Byte patterns")).font(.headline)
                    .infoHelp(tr("Ends a connection that another rule allowed when its first bytes match."),
                              more: tr("Only a Deny rule that names this object uses its patterns, and only while Identify protocols is on. They never apply in monitoring mode or while protection is paused, and they never allow anything: a rule is decided before the first data arrives. A pattern is hex with ?? for any byte, 1 to 64 bytes, with at least one byte that is not ??. The offset, or the range of offsets, counts from the first byte of the data and stays within the first 2048 bytes. Up to 8 patterns for each object and 64 in all. A pattern is compared with the first data the filter reads in the chosen direction, which may be shorter than the whole first message."))
                Spacer()
                Text(tr("\(patterns.count) of \(BytePattern.maximumPerObject)")).foregroundStyle(.secondary).font(.caption)
            }
            HStack(spacing: Theme.Spacing.s) {
                TextField(tr("Pattern"), text: $hex, prompt: Text("16 03 ?? 01"))
                    .labelsHidden().textFieldStyle(.roundedBorder).font(.egMono).autocorrectionDisabled()
                    .onSubmit(add)
                    .help(tr("Hex bytes, ?? for any byte"))
                TextField(tr("Offset"), text: $offset, prompt: Text(tr("From")))
                    .labelsHidden().textFieldStyle(.roundedBorder).frame(width: 64)
                    .help(tr("First position the pattern may start at, 0 or more"))
                TextField(tr("Offset end"), text: $offsetEnd, prompt: Text(tr("To")))
                    .labelsHidden().textFieldStyle(.roundedBorder).frame(width: 64)
                    .help(tr("Last position it may start at; empty for exactly the first"))
                Picker(tr("Direction"), selection: $direction) {
                    ForEach(BytePattern.Direction.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .labelsHidden().pickerStyle(.segmented).fixedSize()
                .help(tr("Sent: the first data this Mac sends. Received: the first data it receives"))
                Button(tr("Add"), systemImage: "plus", action: add)
                    .disabled(hex.trimmingCharacters(in: .whitespaces).isEmpty || patterns.count >= BytePattern.maximumPerObject)
            }
            if let message {
                Text(message).font(.caption).foregroundStyle(Theme.attention)
            }
            ForEach(patterns, id: \.self) { pattern in
                HStack(spacing: Theme.Spacing.s) {
                    Text(pattern.hex).font(.egMono).textSelection(.enabled)
                    Spacer()
                    Text(position(pattern)).foregroundStyle(.secondary)
                    TagLabel(pattern.direction.title)
                    Button(tr("Remove"), systemImage: "minus.circle") { remove(pattern) }
                        .labelStyle(.iconOnly).buttonStyle(.borderless).help(tr("Remove this pattern"))
                }
            }
        }
        .onChange(of: hex) { message = nil }
        .onChange(of: offset) { message = nil }
        .onChange(of: offsetEnd) { message = nil }
        .onChange(of: groupID) { message = nil }
    }

    private func position(_ pattern: BytePattern) -> String {
        pattern.offsetEnd.map { tr("at \(pattern.offset) to \($0)") } ?? tr("at \(pattern.offset)")
    }

    private func add() {
        func number(_ text: String) -> Int?? {
            let trimmed = text.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty { return .some(nil) }
            guard trimmed.allSatisfy({ $0.isASCII && $0.isNumber }), let value = Int(trimmed) else { return nil }
            return .some(value)
        }
        guard let start = number(offset), let end = number(offsetEnd) else { message = tr("An offset is a whole number"); return }
        do {
            let pattern = try BytePattern.parse(hex: hex, offset: start ?? 0, offsetEnd: end, direction: direction)
            guard !patterns.contains(pattern) else { message = tr("This pattern is already in the list"); return }
            guard patterns.count < BytePattern.maximumPerObject else {
                message = tr("At most \(BytePattern.maximumPerObject) patterns for one object"); return
            }
            guard var group = model.hostGroups.first(where: { $0.id == groupID }) else { return }
            group.patterns.append(pattern)
            model.updateHostGroup(group)
            guard model.hostGroups.first(where: { $0.id == groupID })?.patterns.contains(pattern) == true else {
                message = tr("At most \(BytePattern.maximumInConfiguration) patterns in all"); return
            }
            hex = ""; offset = ""; offsetEnd = ""; message = nil
        } catch {
            message = shown("\(error)")
        }
    }

    private func remove(_ pattern: BytePattern) {
        guard var group = model.hostGroups.first(where: { $0.id == groupID }) else { return }
        group.patterns.removeAll { $0 == pattern }
        model.updateHostGroup(group)
    }
}
